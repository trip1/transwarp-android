<h1 align="center">Transwarp</h1>

<div align="center">

A WireGuard / AmneziaWG client for Android with an LCARS tactical theme and Tailscale-style mesh features
(gofire mesh enrollment, Full Warp exit toggle, Mesh DNS, Sensor Array, Beam, multi-hop).

[Releases](https://github.com/trip1/android/releases)

</div>

## About

Transwarp is a fork of [WG Tunnel](https://github.com/wgtunnel/android) by Zane Schepke (MIT licensed, see
[LICENSE](LICENSE)). It keeps WG Tunnel's auto-tunneling, AmneziaWG, Lockdown and Local Proxy modes and adds the
mesh features above.

## Features

- **Auto-Tunneling:** Automatically activate tunnels based on your device's active network details.
- **Deferred Endpoint Bootstrapping:** Safely resolves endpoints and updates peers after the tunnel is up for better reliability and leak protection on startup.
- **Handshake Monitoring:** Real-time handshake monitoring for instant tunnel health feedback.
- **AmneziaWG Support:** Full support for AmneziaWG 2.0 through 3.1, providing robust censorship protection.
- **Split Tunneling:** Flexible support for routing specific apps or traffic through the VPN.
- **Split & Encrypted DNS:** Resolve DNS through the tunnel using plain DNS, DoT, or DoH, and optionally split by domain suffix (tunnel or system).
- **Local Proxy Mode:** Expose WireGuard tunnels over a local SOCKS5 or HTTP proxy to browsers or firewall apps (like AdGuard).
- **Lockdown Mode:** Advanced in-app kill switch that blocks all traffic while the tunnel is down.
- **Quick Controls:** Quick Settings tile and home screen shortcuts for easy toggling.
- **Remote Control Support:** Intent-based automation for controlling tunnels and auto-tunneling from automation apps (like Tasker).
- **Dynamic DNS Handling:** Automatically detect and update endpoints on server IP changes without requiring a restart.
- **IPv6 Endpoints:** Automatically upgrade to IPv6 endpoints or fall back to IPv4 based on network conditions without requiring a restart.
- **Android TV Support:** Full support for nearly all features on Android TV.

## Cargo Bay

Open **Mesh → Cargo Bay → Browse roots** on the enrolled Android VPN. The hub must enable Cargo and grant this device LAN and member access. Older hubs return 404. Roots are dedicated exports on the hub, including operator-mounted SMB/WebDAV shares. Android never accepts a mount URL or NAS credentials. Proxy-only mode, excluded apps and IPv6-only hubs are unsupported.

- **Upload file** or **Sync folder here** uses the Android picker. Sync copies the selected local folder’s contents once, recursively, into the displayed export directory. Identical files are skipped; conflicts are counted, never replaced. No deletions or empty-directory creation. Use regular, seekable files (1 GiB each) from local storage, Downloads or Media. Trees require the system external-storage provider, up to 4,096 entries and 64 levels. Hidden, unsafe or overlong names are unsupported. Run a new sync to include later changes.
- **Transfers** uses WorkManager, not a continuously running service. Android may defer or interrupt work. Reconnect the same enrollment and use Cancel / Retry to resume. Uploads need continued read permission and unchanged content. Downloads are published privately only after size and SHA-256 verification. Use **Share file** to export a verified copy. **Remove** discards the record, local copy or partial and unused picker permission, not a hub file. Remove records before replacing an enrollment; a new enrollment cannot access the old queue.
- **Copy 15 min link** and **Paste member link and download** work only for eligible members on the same hub. Links are read-only and expire on hub restart or content change. Clipboard send and copy are manual, plain text only (64 KiB), shared with all Cargo members for five minutes. Expiration on the hub does not clear the Android clipboard.
- **Beam** sends directly to an online peer running a receiver. Keep Cargo open during this foreground transfer (512 MiB max); it does not use the resumable NAS queue.

## Astrometrics

Mesh → Run Diagnostics uses five gateway probes. RTT range is slowest minus fastest;
jitter averages absolute differences between successive replies. Both require two replies.
Nebula reports missed ICMP echoes; WireGuard reports HTTP probe failures, **not** packet loss.
The last 12 runs stay in memory until disconnect or leaving the screen. Peer paths use
fresh status, not peer order. Configured routes are not proof of traffic.

While Mesh is foregrounded, the last 12 recovery events show observed backend downtime
(including manual stops) or time from an underlay change/loss to a receive-counter increase
on the new network. This includes idle time and stats refresh delay, not handshake duration.
Missing observations aren't estimated. No extra polling, routing changes or MTU changes (1300).

## Peer UI polling (offline check)

Sensor Array and Mesh Paths cancel sequential RTT scans when their screen leaves
`RESUMED`. Resume clears old RTTs and starts one fresh scan. Handshake, tunnel
statistics and live-config clocks follow the same lifecycle. A native ping already
in progress may finish; cancellation discards its result before the next peer.
Shared backend status stays live for Beam, widgets, session history and tunnel
coordination. No changes to grants, routing, keepalives or monitoring intervals.

`UiPollingTest` uses virtual time and two instant fake peers. Pause at 0.5 s,
stop 5 s later, resume after another 120 s. Counts are dispatches per loop,
not packets. Baseline: original loop bodies from `039e51ff` with offline probes.

| UI work | Dispatches while paused/stopped, before → after | First dispatch after resume, before → after |
|---|---:|---:|
| Sensor Array / regular Paths (10 s), each | 24 → 0 | 4.5 s → 0 s |
| Battery Paths (60 s) | 4 → 0 | 54.5 s → 0 s |
| Display clock (1 s) | 125 → 0 | 0.5 s → 0 s |

Run with Temurin 21: `./gradlew --offline --max-workers=1 :app:testStandaloneDebugUnitTest --tests '*UiPollingTest'`.
Also checks repeated resume and cancellation mid-scan. This models screen-off
via pause/stop, not hardware behavior, battery use, NAT survival or VPN reconnect time.

## Adaptive start (Android, opt-in)

1. Use two existing enrollments on the **same trusted cluster**, one WireGuard and
   one Nebula. For each in turn, connect manually, apply **Mesh → Smart Routing →
   Away** without sites or failover, then use **Astrometrics → Run adaptive check**.
   For Bulk enable the 10 MB download on **both** checks. Disconnect manually between
   checks. Use the same physical network throughout.
2. Fully disconnect. In the preferred first tunnel’s **Mesh → Adaptive start**,
   select the other enrollment and workload. Verify the two identities with your
   operator before confirming the cluster and starting. Only common hub services
   are comparable: mesh peers, reachability and overlay addresses can differ.
   The result names the selected profile and reason. Use the Tunnels switches for
   manual control. No live switching, retries on refusal or background benchmarks.

There is no shared enrollment CA pin in the stored profiles. Each start requires
explicit confirmation. Both VPN-bound directories must identify the same serving
WireGuard key, and enrolled hub names, primary hosts and WG-side DNS must match.
Nebula reaches that DNS through the mapped lighthouse (second IPv4 octet + 1).
These checks supplement, not replace, user verification.

Current gofire eligibility: two unprofiled clients already granted LAN, no admin,
exit or service grants, with matching nonempty LAN routes and fresh Away grants.
`shields: true` signals directory support; all grant booleans and the expiry field
must be present. Officer and Captain include exit, and limited profiles lack full
LAN access. No access is added. Extra WireGuard nodes retain only their enrolled
/32s after directory key/name/address verification, not as failover targets.
Nebula must be a plain client with the default single allow-any inbound rule;
group-specific rules are excluded. Certificate group membership itself is not a
directory grant and is not exposed separately in the enrollment JSON.
Auto Tunnel, always-on, global overrides, per-app exclusions,
custom DNS modes, standby routing, admin and restricted profiles are not supported.
If verification fails, refresh both grants/checks or connect manually.

Checks use the same five VPN-bound HTTP gateway probes, not Nebula ICMP or the
quality gauge. With at least two replies, cost = mean RTT + 2 × successive jitter
(4 × for Interactive/gaming) + 5 × HTTP failure percentage points. Bulk uses higher
measured download Mbps only with ≤5% failures. A challenger must improve by ≥20%
**and** ≥5 ms of cost or ≥5 Mbps. Insufficient timings keep the last winner for the
pair or the chosen first profile; missing trust/grant evidence refuses the start.
Observations and winner are memory-only, invalidated on observable Android underlay
change/loss or process restart. Checks last at most 15 minutes; the existing 10-minute
routing grant limit still applies. No idle polling or MTU change (1300).

## Nebula roaming

Only a confirmed Smart Routing **Home** session ranks the hub’s advertised LAN routes.
They must be private, within enrollment and separate from the mesh. Neither an SSID,
a private address nor legacy `preferred_ranges` grants trust. Without confirmation or
LAN hints there is no ranking; static endpoints, discovery and relay fallback remain.

A change of Android underlay revokes session trust. After 750 ms of stability the existing
`Nebmobile.rebind()` refreshes lighthouse advertisements. Nebula v1.12.0 re-queries
on outbound traffic after rebind (`inside.go`) and retries direct paths from relay
through `HostInfo.TryPromoteBest` (client traffic, default every 1,000 promotion checks).
This is not an immediate or guaranteed direct switch. No additional timer probes.

Mesh and Astrometrics use fresh hostmap evidence: a current remote inside a confirmed
LAN is **direct LAN**, a public remote **direct WAN**, and a relay without a direct
remote **relay**. Missing, stale or ambiguous evidence is **unknown**. These labels
do not change routes, firewall rules, exit choices or the 1300-byte MTU.

## Building

The app consumes published [core](https://github.com/wgtunnel/core) artifacts from Maven Central by default (`libs.bundles.wgtunnel.core`). That is enough for most app-only work.

```sh
git clone https://github.com/trip1/android
cd android
./gradlew assembleDebug
```

### Local full build (app + core)

To build against a local core checkout (native JNI, backend, parser, hevtunnel), clone **core next to this repo**:

```
parent/
  android/    # this repository
  core/       # https://github.com/wgtunnel/core
```

```sh
cd /path/to/parent
git clone https://github.com/trip1/android
git clone https://github.com/wgtunnel/core
cd android
```

You also need the [core build requirements](https://github.com/wgtunnel/core#requirements) (JDK 21, Android NDK, `make`, a C toolchain).

Then switch Gradle from Maven Central to the composite build:

1. In `settings.gradle.kts`, uncomment the local-dev `includeBuild`:

```kotlin
// Local dev
includeBuild("../core") {
	dependencySubstitution {
		substitute(module("com.wgtunnel.tunnel:backend"))
			.using(project(":backend"))
		substitute(module("com.wgtunnel.tunnel:backend-android-jni"))
			.using(project(":backend-android-jni"))
	}
}
```

2. In `app/build.gradle.kts`, comment out the Maven bundle and uncomment the local-dev implementations:

```kotlin
dependencies {
    implementation(project(":logcatter"))
    implementation(project(":networkmonitor"))
    // implementation(libs.bundles.wgtunnel.core)

    // Local dev
    implementation("com.wgtunnel.tunnel:backend")
    implementation("com.wgtunnel.tunnel:backend-android-jni")
}
```

3. Build from `android/`:

```sh
./gradlew assembleDebug
```

Do not commit those Gradle edits. Restore the commented `includeBuild` and Maven `libs.bundles.wgtunnel.core` dependency before opening a PR.
