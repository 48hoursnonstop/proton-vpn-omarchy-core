# 0.9.12 — Recover stale VPN tunnels

An owned VPN could remain marked connected after its encrypted Local Agent
channel stopped responding. The agent now checks the channel independently of
the panel and tries to reconnect using the original profile settings. Automatic
targets prefer another eligible server when available. Explicit server choices
remain pinned.

Recovery allows up to three attempts and retains the kill switch when enabled.
If those attempts fail, the agent reports the failure and an explicit disconnect
can release the standard kill switch. NetworkManager activation errors retain
the reported cause and list other tunnel interfaces as diagnostic context.

Validation included 176 Rust tests, an isolated NetworkManager routing test, and
a real authenticated Stealth connection. The live test verified reconnection
after a closed control channel and after roughly five minutes of silence.
It also verified the persistent error and retained block when recovery attempts
failed, and HTTPS access after an explicit disconnect. Routes were sampled for
both IPv4 and IPv6. The fault was induced on a test machine.

The matching plugin release also restores the Omarchy 4.6 bar icon, uses theme
colors with a readable fallback, and exposes the persistent recovery error.
