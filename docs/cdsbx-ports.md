# cdsbx: local TCP publishing and supervised sandboxes

`--publish 8080:3000` works with `--network none` (the default). It accepts TCP on **Windows 127.0.0.1:8080** and connects to **guest 127.0.0.1:3000**. There is no NIC, virtual switch, NAT rule, Windows firewall exception, guest route to the host or NVX host-loopback grant. The guest still has its own loopback device. Publishing is independent of outbound network policy.

**Security boundary:** loopback binding prevents LAN access, but does not restrict clients by Windows user. Other local processes—including processes running as other Windows users—can connect. Treat published services as exposed to the local machine and require application-level authentication for sensitive endpoints. `create`, `run` and live `publish` print this warning.

```powershell
cdsbx create webapp --profile dev --network none --publish 8080:3000
cdsbx start webapp
cdsbx exec webapp -- /bin/sh -ec 'echo hello > /tmp/index.html; httpd -p 127.0.0.1:3000 -h /tmp'
curl.exe --noproxy '*' http://127.0.0.1:8080/
cdsbx ports webapp --json
cdsbx publish webapp 8081:3000
cdsbx unpublish webapp 8080
cdsbx stop webapp
```

`create` saves configuration; it neither boots Linux nor reserves ports. `start` returns after setup and listener binding. A mapping does not start its service; if nothing listens in Linux, the connection closes. Use `exec` for a foreground server in another terminal or launch a daemon as in the example. For Docker, publish the container's port to a guest TCP port first, then map that guest port with cdsbx. The Docker socket is not forwarded.

Use `--publish HOST:GUEST` repeatedly on `create` or disposable `run`. Both ports must be decimal numbers from 1 to 65535. Host ports must be unique per sandbox. There are no wildcard, LAN, IPv6, UDP, reverse-forward or arbitrary destination options. A published service can exchange arbitrary data on an accepted connection. Treat its replies as untrusted.

## Lifecycle

`ports` lists configured pairs (also when stopped or paused), not a service health check. `publish NAME HOST:GUEST` and `unpublish NAME HOST` persist changes across restarts. A running sandbox applies changes immediately. Removing a port also closes its open connections. On a stopped or paused sandbox, binding is deferred to start or resume. A busy port fails the operation instead of choosing another address or port. Releasing a port allows other processes to bind it.

`pause` freezes workloads and closes published connections and listeners. `resume` reserves the complete set before thawing; if any port is unavailable the VM remains paused. Clients must reconnect. `stop`, reset, worker exit and supervisor loss release the listeners. Stopping terminates active commands; losing an individual exec client cancels its command group, not other execs. After an abrupt exit, `inspect` checks the saved VM process identity, and `stop` or the next `start` reconciles stale state.

Optional `create --idle-pause-secs 300 --idle-stop-secs 900` pauses after five idle minutes and stops after fifteen total idle minutes. Either timer may be omitted; both are off by default. An attached command, interactive shell or open published connection counts as activity, even if quiet. Background processes and outbound proxy traffic alone do not. A control request such as `resume` resets the timer; automatic pause does not. Resume explicitly; a connection cannot wake a paused sandbox.

## Transport and embedding

CLI `start` creates an on-demand, per-user supervisor process for that VM, not a system service. It owns the Windows kill-on-close job, gateway when configured, TCP listeners and the single NVX control connection. Other invocations use a local-only Windows named pipe, verify the server process identity and authenticate with a per-run capability protected by user DPAPI. No management port listens on TCP. `inspect` and `ports` do not expose the capability.

The v2 protocol multiplexes numbered exec and TCP streams on `/dev/hvc2`. Only a host accept can open a TCP stream; the guest receives a port, never a destination address. Data has independent credit in each direction (four frames of at most 16 KiB per stream), returned after local writes. TCP half-close drains queued data. Limits per VM are 32 published ports, 32 concurrent forwarded connections and 16 concurrent execs. A slow exec consumer withholds its own output credits. All streams share transport bandwidth; this is meant for local development, not high-throughput networking. Use a matching rebuilt `cdsbx-init` and host and recreate incompatible templates.

For an embedded UI, depend on `cdsbx` with `default-features = false`. No CLI process is required. Run blocking APIs off the UI thread:

```rust
use cdsbx::{Config, Host, Launch, Profile, PublishedPort};

fn serve(host: &Host) -> anyhow::Result<()> {
    host.create("webapp", Config {
        profile: Profile::Dev,
        publish: vec![PublishedPort { host: 8080, guest: 3000 }],
        ..Default::default()
    })?;
    let guard = host.start_supervised("webapp", Launch::Auto)?;
    // Other threads can use Host::exec with separate Streams implementations.
    host.publish("webapp", "8081:3000".parse()?)?;
    host.unpublish("webapp", 8080)?;
    host.stop("webapp")?;
    guard.wait()
}
```

Keep the `Guard` alive: dropping it stops the VM. `Host::start_supervised` always runs the supervisor in-process, including for a VM with no initial mappings. `Host::start` returns `Some(Guard)` for networked, published or idle-managed sandboxes; its legacy plain offline `None` path detaches without a supervisor and supports only one exec at a time. Use `start_supervised` to add the first mapping live to an otherwise offline VM. `Host::ports` returns the configured `Vec<PublishedPort>`. Idle timers apply only to named sandboxes.
