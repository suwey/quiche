# anywhere conformance harness

Black-box matrix test: distribute the real `anywhere` binary to every platform,
take nodes one by one from the node pool (injected into the template with
`tag = "test"`), run G/Y/X connectivity checks, and aggregate the results into
an HTML report. Platform-level differences in the protocol stack
(cross-compiled BoringSSL, CA certificates, socket behavior) only surface when
real binaries run on real machines — a layer `cargo test`'s in-process loopback
tests cannot reach.

Only network protocols are covered; tun- and UI-related features are not
tested.

## Usage

```sh
# Real-node matrix (distribution test): all nodes, one platform
python3 anywhere/harness/conformance.py -c ~/anywhere-test -r ~/quiche/packs/release -p windows

# Multiple platforms (optional -arch suffix)
python3 anywhere/harness/conformance.py -c ~/anywhere-test -r ~/quiche/packs/release -p windows-x64,android-arm64

# Self-loopback test (decoupled from the distribution test): the device talks to
# its own anywhere server, protocol by protocol
python3 anywhere/harness/conformance.py -c ~/anywhere-test -p mac -s

# Test one node / continuous mode / override probes per site / generate configs only
python3 anywhere/harness/conformance.py -c ~/anywhere-test -n yt
python3 anywhere/harness/conformance.py -c ~/anywhere-test -d 30
python3 anywhere/harness/conformance.py -c ~/anywhere-test -C 6
python3 anywhere/harness/conformance.py -c ~/anywhere-test --dry-run
```

- `-c` config directory (see config/), `-r` artifacts directory
  (`build_on_mac.sh --release --pack` writes to `packs/release/`; when a
  platform section has no `file=`, the binary is picked from there by arch).
- The HTML report (inline SVG charts: per-site p50 bar comparison plus a
  per-node probe timeline) is written to the `-c` directory; per-run artifacts
  (final configs, client logs, results.json with per-run sample series) go to
  `<c>/run/<timestamp>/`. Exit code is 0 only when every node passes.

## Config directory contract (config/ holds sanitized examples)

| File | Purpose |
|---|---|
| `config.toml` | Common client template. Nodes are injected at the `##test node##` placeholder; tun is not put in the template (the matrix uses socks5 throughout) |
| `outbounds.toml` | Real node pool (distribution test), tested one at a time. Tags are auto-named when omitted; urltest/direct are skipped |
| `server.toml` | Self-loopback server template. Inbounds are injected at the `##test inbound##` placeholder; `[[users]]` passwords are randomly generated each round by the harness |
| `inbounds.toml` | Self-loopback inbound pool, the counterpart of outbounds.toml (anytls / vless / mless-ws / vless-reality / shadowsocks-2022; quic kept commented out) |
| `test.toml` | `[test]` parameters plus per-platform transport sections (a section means it gets tested) |
| `<platform>.toml` | Optional overrides: tables deep-merge, arrays and scalars replace wholesale; missing or empty file = use the template |

Arch resolution: CLI `-p <p>-<arch>` > toml `[<p>] arch` > automatic default
for single-arch platforms; a CLI/toml arch conflict aborts the run with an
error.

## Self-loopback test (-s, decoupled from the distribution test)

Server and client run together on the same device: `curl → socks5 → client →
server inbound on 127.0.0.1 → direct outbound`. The distribution matrix proves
the protocol stack works cross-platform, while a self-loopback failure points
at the **inbound (server-side) implementation** — the two are complementary.

- Assembly: each inbound block in `inbounds.toml` replaces the `server.toml`
  placeholder and the server restarts once per protocol; the client side gets
  an auto-generated paired outbound — the same random UUID on both sides,
  an x25519 key pair generated on the fly with the public key paired in, the
  ws path mirrored from the server, and a self-signed certificate with
  `insecure = true` (mless turns off tls_fragment). Both configs are
  round-trip self-checked.
- Probe target `[test] self_sites` (by default only `https://www.baidu.com/`):
  the server's egress is the local machine's network, so the target must be
  directly reachable — polluted/blocked targets are covered by the real-node
  matrix instead.
- Report row name `self:<protocol>`; all protocols' timelines merge into a
  single chart.
- Commented-out pool entries (quic: client outbound fields still need to be
  aligned) enter the self-loop once uncommented after implementation. The
  shadowsocks-2022 password uses the unified `[[users]]` contract: the harness
  generates an `"iPSK:userPSK"` composite value each round, with the same
  string and spelling in the server users table and the client outbound.

Per-platform transport:

- **mac**: local subprocess, curl hits the local socks5 port directly.
- **android**: raw binary (the `cargo ndk` bin, not the .apk) pushed to
  `/data/local/tmp`, run in the foreground via `adb shell` (shell uid, no
  root, no UI automation); `adb forward` pulls the socks5 port back to the
  mac where local curl drives it.
- **windows / linux**: passwordless ssh. **Deploy directory = the parent of
  `[ui] serve_path` in `<platform>.toml`** (e.g. `serve_path = "D:/rust/ui"`
  → deploy to `D:/rust/`); the binary and `ui/` are both pushed as tgz and
  extracted remotely with `tar`, and each node's final config is pushed as a
  single file. `serve_path` must be configured and is never rewritten.
  The deploy directory **must already exist** (the harness only probes it,
  never creates it, and aborts if missing so a `serve_path` typo cannot
  silently create the wrong directory). `ui/` is mirrored strictly: first
  delete the remote `<deploy dir>/ui` (the target is strictly limited to
  serve_path itself, must end in `/ui`, and forbids `..` and wildcards), then
  push and extract `ui.tgz`; all other files are overwritten but not deleted.
  The client runs in the foreground of a session carrying its own `ssh -L`
  tunnel; killing the session stops it.

All remote distribution (windows/linux/android) ships compressed archives
first: push tgz, extract remotely, delete the remote archive — this avoids
the jitter of long single-connection transfers and many small-file pushes.

Test chain (distribution): curl → socks5(device) → anywhere client → real
node → G/Y/X.
Test chain (self-loop): curl → socks5 → client → 127.0.0.1 server → direct →
self_sites.
Verdict: per-site success rate ≥ pass_ratio with at least one success; the
first request is recorded separately as `first_ms` (including the handshake)
and is not mixed into the steady-state p50.

Two sampling modes (`duration_s > 0` takes precedence over `count`, same
verdict rule):

- **count mode** (default `count = 4`): a fixed number of probes per site;
  fast, for regression. Count mode has no total-time cap, so slow nodes still
  get the full sample count.
- **duration mode** (`duration_s = 30` or CLI `--duration 30`): probe at a
  steady `interval_ms` for the whole duration, with roughly duration/interval
  samples; the timeline chart then becomes a genuine time series, making
  jitter, dropped streams and slow nodes immediately visible.

## Set up a private test directory

```sh
cp -R anywhere/harness/config ~/anywhere-test   # outside the repo, your own dir
# edit ~/anywhere-test/{test.toml,outbounds.toml} and fill in real values
```

**outbounds.toml in the repo is sanitized** (server/password/sni/reality/wss
are all placeholders). Real node values belong only in your private
directory — never commit them; keep private directories like `~/anywhere-test`
outside git's control.
