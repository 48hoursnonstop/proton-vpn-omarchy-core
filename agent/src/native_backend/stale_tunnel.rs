use super::*;
use crate::operations::is_cancelled_error;
use tokio::time::{self, Instant};

const RECOVERY_CLIENT: &str = "agent-tunnel-recovery";
const HEALTH_INTERVAL: Duration = Duration::from_secs(60);
// Allow for in-flight Local Agent work, including port-forwarding refresh.
const STALE_AFTER: Duration = Duration::from_secs(300);
const HEALTHY_RESET_AFTER: Duration = Duration::from_secs(300);
const RETRY_DELAYS: [Duration; 3] = [
    Duration::ZERO,
    Duration::from_secs(5),
    Duration::from_secs(15),
];

#[derive(Clone, Default)]
pub(super) struct RecoveryBudget {
    pub(super) failed_servers: Vec<String>,
    attempts: usize,
}

impl RecoveryBudget {
    fn next_delay(&mut self) -> Option<Duration> {
        let delay = *RETRY_DELAYS.get(self.attempts)?;
        self.attempts += 1;
        Some(delay)
    }

    pub(super) fn record_failed_server(&mut self, name: String) {
        if !self.failed_servers.contains(&name) {
            self.failed_servers.push(name);
        }
    }
}

struct TunnelHealth {
    last_healthy: Instant,
    healthy_since: Instant,
}

impl TunnelHealth {
    fn new(now: Instant) -> Self {
        Self {
            last_healthy: now,
            healthy_since: now,
        }
    }

    fn deadline(&self) -> Instant {
        self.last_healthy + STALE_AFTER
    }

    fn observe_healthy(&mut self, now: Instant) -> bool {
        if now.duration_since(self.last_healthy) >= HEALTH_INTERVAL * 2 {
            self.healthy_since = now;
        }
        self.last_healthy = now;
        now.duration_since(self.healthy_since) >= HEALTHY_RESET_AFTER
    }
}

impl NativeRuntime {
    pub(super) fn start_tunnel_watch(
        self: &Arc<Self>,
        updates: mpsc::UnboundedReceiver<AgentUpdate>,
        attempt: u64,
        params: Value,
        budget: RecoveryBudget,
    ) {
        tokio::spawn(Arc::clone(self).watch_local_agent(updates, attempt, params, budget));
    }

    async fn watch_local_agent(
        self: Arc<Self>,
        mut updates: mpsc::UnboundedReceiver<AgentUpdate>,
        attempt: u64,
        params: Value,
        mut budget: RecoveryBudget,
    ) {
        let mut health = TunnelHealth::new(Instant::now());
        let mut interval = time::interval_at(Instant::now() + HEALTH_INTERVAL, HEALTH_INTERVAL);
        interval.set_missed_tick_behavior(time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;
                _ = time::sleep_until(health.deadline()) => break,
                update = updates.recv() => match update {
                    Some(AgentUpdate::Status(status)) => {
                        if self.check_connection_attempt(attempt).is_err() {
                            return;
                        }
                        let mut snapshot = AgentSnapshot::from_status(&status);
                        if snapshot.hard_jailed {
                            let reason = snapshot.reason.clone()
                                .unwrap_or_else(|| "Proton restricted this VPN session".into());
                            *self.local_agent_snapshot.write().await = snapshot;
                            if let Ok(observation) = self.observe_blocking().await {
                                self.emit_connection(&observation, Some(&reason)).await;
                            }
                            self.disconnect_rejected_tunnel(attempt).await;
                            return;
                        }
                        if snapshot.connected && health.observe_healthy(Instant::now()) {
                            budget = RecoveryBudget::default();
                        }
                        // A status-only heartbeat does not request statistics.
                        let mut previous = self.local_agent_snapshot.write().await;
                        if status.features_statistics.is_none() {
                            snapshot.netshield_malware = previous.netshield_malware;
                            snapshot.netshield_ads = previous.netshield_ads;
                            snapshot.netshield_trackers = previous.netshield_trackers;
                        }
                        *previous = snapshot;
                        drop(previous);
                        if let Ok(observation) = self.observe_blocking().await {
                            if self.check_connection_attempt(attempt).is_err() {
                                return;
                            }
                            self.emit_connection(&observation, None).await;
                        }
                        self.emit_features().await;
                    }
                    Some(AgentUpdate::Error(_)) => {
                        // Only a healthy status can extend the deadline. A
                        // stream of errors cannot keep the tunnel alive.
                        health.healthy_since = Instant::now();
                    }
                    Some(AgentUpdate::Stopped) | None => break,
                },
                _ = interval.tick() => {
                    if self.check_connection_attempt(attempt).is_err() {
                        return;
                    }
                    // The existing encrypted control channel is the probe.
                    // Do not send traffic to an external health-check host.
                    let agent = self.local_agent.lock().await;
                    if let Some(agent) = agent.as_ref() {
                        let _ = agent.request_health().await;
                    }
                },
            }
        }
        self.recover_stale_tunnel(attempt, params, budget).await;
    }

    async fn recover_stale_tunnel(
        self: &Arc<Self>,
        attempt: u64,
        params: Value,
        mut budget: RecoveryBudget,
    ) {
        // The lease covers all retries, so the existing lifecycle monitor
        // cannot start another sequence between attempts. If a setting/auth
        // operation is finishing, wait without mutating the active tunnel.
        let lease = loop {
            if self.check_connection_attempt(attempt).is_err() {
                return;
            }
            match self
                .events
                .operations
                .begin(RECOVERY_CLIENT, "connection.connect")
            {
                Ok(lease) => break lease,
                Err(error) if error.code == "operation_conflict" => {
                    time::sleep(Duration::from_secs(1)).await;
                }
                Err(_) => return,
            }
        };

        let result = self.run_tunnel_recovery(attempt, params, &mut budget).await;
        if let Err(error) = &result {
            if !is_cancelled_error(&error.code) {
                self.finish_failed_recovery(attempt).await;
            }
        }
        let result = result.as_ref().map(|_| ()).map_err(error_message);
        self.events
            .operations
            .finish(lease, result.as_ref().map(|_| ()));
    }

    async fn finish_failed_recovery(&self, attempt: u64) {
        let _network = self.network_write.lock().await;
        if self.check_connection_attempt(attempt).is_err() {
            return;
        }
        if let Ok(observation) = self.observe_blocking().await {
            let known_uuid = self.owned_connection_uuid.lock().await.clone();
            if observation.state != TunnelState::Disconnected
                && (!observation.owned || observation.uuid != known_uuid)
            {
                return;
            }
            if observation.owned && observation.uuid == known_uuid {
                if let Some(uuid) = known_uuid {
                    let settings = self.state.read().await.settings.clone();
                    if self.ensure_recovery_protection(&settings).await.is_ok() {
                        let _ = self.teardown_owned_connection(&uuid, true).await;
                    }
                }
            }
        }
        if self.check_connection_attempt(attempt).is_err() {
            return;
        }
        *self.recovery_failure.write().await =
            Some("The VPN tunnel stopped responding. Reconnect or choose another server.".into());
        if let Ok(observation) = self.observe_blocking().await {
            self.emit_connection(&observation, None).await;
            self.emit_features().await;
            self.emit_backend_state(None).await;
        }
    }

    async fn run_tunnel_recovery(
        self: &Arc<Self>,
        attempt: u64,
        params: Value,
        budget: &mut RecoveryBudget,
    ) -> NativeResult<Value> {
        self.check_connection_attempt(attempt)?;
        let observation = self.observe_blocking().await?;
        let owned_uuid = self.owned_connection_uuid.lock().await.clone();
        if owned_uuid.is_none()
            || (observation.state != TunnelState::Disconnected
                && (!observation.owned || observation.uuid != owned_uuid))
        {
            // A stale channel can close just as NetworkManager loses the
            // link. The last owned UUID still identifies our attempt in that
            // case. An active tunnel from another client is out of scope.
            return Err(NativeError::new(
                "connection_cancelled",
                "The owned tunnel changed",
            ));
        }
        if let Some(target) = self.state.read().await.selected.as_ref() {
            budget.record_failed_server(target.logical.name.clone());
        }

        let mut error = NativeError::new("stale_connection", "VPN recovery attempts exhausted");
        while let Some(delay) = budget.next_delay() {
            self.events
                .stage("connection.connect", "tunnel.preparing_connection", true);
            tokio::select! {
                biased;
                cancelled = self.wait_for_connection_cancel(attempt) => return Err(cancelled),
                _ = time::sleep(delay) => {}
            }
            // Cached, signed endpoints and existing credentials are sufficient
            // here. Public API refresh through a stale tunnel can take minutes.
            match self.connect_tunnel(params.clone(), attempt, budget).await {
                Ok(result) => return Ok(result),
                Err(failure) if !failure.retryable || is_cancelled_error(&failure.code) => {
                    return Err(failure);
                }
                Err(failure) => error = failure,
            }
        }
        Err(error)
    }

    async fn disconnect_rejected_tunnel(&self, attempt: u64) {
        let _network = self.network_write.lock().await;
        if self
            .connection_attempt
            .compare_exchange(
                attempt,
                attempt.wrapping_add(1),
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
        {
            let _ = self.disconnect_inner().await;
        }
    }

    pub(super) async fn ensure_recovery_protection(
        &self,
        settings: &NativeSettings,
    ) -> NativeResult<()> {
        let network = self.network.clone();
        let mode = settings.killswitch;
        tokio::task::spawn_blocking(move || network.ensure_recovery_block(mode))
            .await
            .map_err(join_error)??;
        self.recovery_block.store(mode != 0, Ordering::Release);
        Ok(())
    }

    // The network lock is held. An explicit stop may release the standard
    // block after a failed recovery left no VPN profile to disconnect.
    pub(super) async fn clear_failed_recovery(&self) -> NativeResult<bool> {
        let blocked = self.recovery_block.load(Ordering::Acquire);
        if !blocked && self.recovery_failure.read().await.is_none() {
            return Ok(false);
        }
        let observation = self.observe_blocking().await?;
        if observation.state != TunnelState::Disconnected {
            return Ok(false);
        }
        if blocked {
            let settings = self.state.read().await.settings.clone();
            self.reconcile_kill_switch(
                settings.killswitch,
                false,
                None,
                settings.ipv6_leak_protection,
            )
            .await?;
        }
        self.recovery_block.store(false, Ordering::Release);
        *self.recovery_failure.write().await = None;
        self.emit_connection(&observation, None).await;
        self.emit_features().await;
        Ok(true)
    }

    pub(super) async fn restored_recovery_params(&self, observation: &TunnelObservation) -> Value {
        if let Some(profile_id) = &observation.profile_id {
            if let Ok(resolved) = self.events.store.request(
                RECOVERY_CLIENT,
                "connection.resolve",
                json!({"selection": {"type": "profile", "profileId": profile_id}}),
            ) {
                if let Some(params) = resolved.get("connect_params") {
                    return params.clone();
                }
            }
        }
        let state = self.state.read().await;
        let name = state.selected.as_ref().map(|target| &target.logical.name);
        json!({"target": {"server_name": name}})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_silent_channel_reaches_the_deadline_and_healthy_status_extends_it() {
        let start = Instant::now();
        let mut health = TunnelHealth::new(start);
        time::advance(HEALTH_INTERVAL).await;
        assert!(!health.observe_healthy(Instant::now()));
        time::sleep_until(health.deadline()).await;
        assert_eq!(start.elapsed(), HEALTH_INTERVAL + STALE_AFTER);
    }

    #[test]
    fn brief_responses_do_not_reset_the_recovery_budget() {
        let start = Instant::now();
        let mut budget = RecoveryBudget::default();
        let mut health = TunnelHealth::new(start);
        for delay in RETRY_DELAYS {
            assert_eq!(budget.next_delay(), Some(delay));
            // A new tunnel inherits the consumed budget.
            budget = budget.clone();
            assert!(!health.observe_healthy(start + HEALTH_INTERVAL));
        }
        assert_eq!(budget.next_delay(), None);

        for tick in 2..5 {
            assert!(!health.observe_healthy(start + HEALTH_INTERVAL * tick));
        }
        assert!(health.observe_healthy(start + HEALTHY_RESET_AFTER));
    }
}
