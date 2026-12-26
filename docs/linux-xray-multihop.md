# Linux Xray custom configs and multi-hop

This fork adds Xray share-URI/JSON custom configs and multi-hop chaining to the Linux client.
The Windows and macOS builds do not bundle or expose these features yet.

## Scope

- **Platform:** Linux x86_64 and aarch64. IPv4 egress only; IPv6 stays blocked.
- **Xray runtime:** `Xray-core 26.11.9`, bundled as `windscribexray` in the Linux package
  (`/opt/windscribe/windscribexray`). The helper looks for the bundled binary first and only
  falls back to a root-owned `/usr/bin/xray` or `/usr/local/bin/xray` for development builds.
- **Custom configs:** OpenVPN `.ovpn`, WireGuard `.conf`, and Xray share URIs
  (`vless://`, `vmess://`, `trojan://`, `ss://`) or Xray JSON.
- **Multi-hop:** entry, optional Buffer 1, optional Buffer 2, and exit. The helper supports up to
  8 hop slots (`xray0..xray7`, `tun420..tun427`, `utun420..utun427`). `stunnel`/`wstunnel` are
  loopback sub-transports and do not consume a hop slot.
- **Non-Linux behavior:** Xray custom configs are marked invalid or rejected at import, the
  multi-hop row/tab/tray action is hidden, and persisted multi-hop state is ignored.

## Bundling Xray

`tools/deps/install_xray.py` downloads the pinned official release asset, verifies its SHA-256
digest, checks the reported version, and installs it to
`build-libs/<product>/xray/xray`. The pinned assets are:

| Architecture | Release asset | SHA-256 |
| --- | --- | --- |
| x86_64 | `Xray-linux-64.zip` | `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82` |
| aarch64 | `Xray-linux-arm64-v8a.zip` | `64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be` |

`tools/build_all --dev-mode` runs the script automatically on Linux before CMake configure.
CMake requires exactly `Xray 26.11.9`, copies the binary into the Linux package as
`windscribexray`, and fails with an actionable error if no valid binary is available.

Manual options:

```bash
python3 tools/deps/install_xray.py
python3 tools/deps/install_xray.py --force
WINDSCRIBE_XRAY_BINARY=/path/to/xray tools/build_all --dev-mode
```

For offline builds, install `Xray 26.11.9` yourself and pass its path through
`WINDSCRIBE_XRAY_BINARY` (or `-DWINDSCRIBE_XRAY_BINARY=/path/to/xray`).

## Build and test

Follow the Linux prerequisites and vcpkg setup in `README.md`, then:

```bash
cd tools
./build_all --dev-mode --build-tests
cd ..
ctest --test-dir build --output-on-failure
```

Targeted checks for these features:

```bash
ctest --test-dir build -R 'xrayconfig|xraycustomconfig|multihop_policy|tunnelinterfacenames' --output-on-failure
```

`tunnelinterfacenames` reads the NetworkManager drop-in and verifies that every interface the
helper can create for up to 8 hops is listed as unmanaged. `tools/security/leak_test.py` is the
manual leak check for a real connected client; run it only inside a disposable namespace or VM,
never against the host routing or firewall.

The GitHub Actions workflow `.github/workflows/linux-xray-multihop.yml` runs the same build and
unit tests on `ubuntu-24.04`.

## Attribution

Xray-core is distributed under the Mozilla Public License 2.0. The attribution entry is in
`src/client/client-common/licenses/open_source_licenses.txt`.
