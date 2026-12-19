# ObserverIP firmware updater

`observerip` is a Rust CLI for updating one original Ambient Weather ObserverIP module from Linux or macOS. It uses the same discovery, selected-module upgrade request, and TFTP download as the vendor’s IP Tools.

## Install

From this repository, with a stable Rust toolchain installed, run

```sh
cargo install --path . --locked
observerip --help
```

## Update a module

Connect the computer and module by Ethernet to the same local network. Download a firmware image for your station from Ambient Weather. The vendor lists 4.6.2 for the original ObserverIP and directs WS-0900-IP owners to use 4.5.8. The ObserverIP 2.0 has its own update procedure. The CLI accepts a local image without a version allowlist, so choose the image using the station model. [Original ObserverIP firmware downloads](https://ambientweather.com/faqs/question/view/id/1718/) · [ObserverIP 2.0 instructions](https://ambientweather.com/faqs/question/view/id/3372/)

1. Find the module and match the MAC address to the label on the unit.

   ```sh
   observerip discover
   ```

2. Replace the example host address and MAC below with your computer’s Ethernet IPv4 address and the module’s MAC. Pass the path of the firmware you downloaded.

   ```sh
   observerip update --host-ip 192.0.2.10 --mac 00:0E:C6:12:34:56 \
     ./WH26x2_v4.6.2_0xB064B0E2.bin
   ```

3. Keep the module powered until the CLI reports **Transfer complete**. The MAC selects the module that receives the upgrade trigger. The first TFTP read request from any address starts the transfer, and replies must come from that requester's IP. If acknowledgments stop, the CLI drops the session and waits for a new request. If the requester reports a TFTP error, the CLI stops. Press Ctrl-C to stop waiting.

4. The CLI reports the TFTP requester and the sender of the final acknowledgment. Confirm the requester is the module you selected before pressing the reset button on its back. After it restarts, run `observerip discover` again and open the discovered address in a browser. Check the displayed version to verify which firmware is running. [Ambient Weather update procedure](https://ambientweather.com/faqs/question/view/id/1722/)

Use `--broadcast` with either command if the default `255.255.255.255` discovery goes out the wrong interface. For example, use `--broadcast 192.0.2.255` on the `192.0.2.0/24` network. The firmware basename must use printable ASCII and fit in 127 bytes. That is the CLI's own rule, so that the name ends with a NUL in the Upgrade request's 128-byte field. The 4.6.2 image saves only the first 63 bytes, but the CLI serves the image whatever name the module requests.

Discovery uses UDP 25120 and 25122. An update also uses UDP 25125 and 25124 for the request, UDP 69 for the TFTP listener, and an OS-assigned UDP port for the transfer. Close any other TFTP listener on the chosen host address. If the OS denies binding UDP 69, rerun the update with `sudo "$(command -v observerip)" update ...` and the same arguments. On macOS this is the usual case: an unprivileged process may bind UDP 69 only on the wildcard address, and the CLI binds the `--host-ip` address, as both vendor apps do.

## Power-on recovery

Power-on recovery is available through the vendor’s IP Tools. With the module powered off, start the vendor updater with the firmware selected and no module selected. The vendor updater listens on UDP 67 for BOOTP/DHCP and UDP 69 for TFTP. Reconnect power after both listeners are ready. The startup reply tells the module where to request the firmware. [Vendor recovery procedure](https://ambientweather.com/mwdownloads/download/link/id/477#page=30) · [Protocol notes](docs/ObserverIP-Firmware-and-Passive-Capture.md)

## Development

The automated tests use only localhost, private network namespaces and a loopback test peer, never a real module. Run the same checks as Linux and macOS CI.

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The updater and simulator CLI suites share a [test launcher](test-support/src/isolation.rs) and [child process owner](test-support/src/process.rs). Both suites take turns on the fixed UDP ports. A mutex serializes threads within each binary. Binaries from the same checkout share a writable lock file in the system temporary directory. If you set `TMPDIR`, use the same local directory with file locking for both suites. The lock requires no writes to the checkout.

[`tests/cli.rs`](tests/cli.rs) runs `observerip` against a test peer. The [supervisor](tests/support/supervisor.rs) keeps a client running after the updater exits so the client can finish writing its file. Each scripted read attempt records the bytes received, any relay observations and how the attempt ended. A client sending its last ACK can still leave the updater waiting for that ACK.

Every test that starts the updater verifies its network isolation first, including tests for invalid arguments.

- On macOS the CLI runs under `sandbox-exec` with `scripts/localhost-only.sb`, which lets it send only to `127.0.0.1`. A check runs first, with the test binary itself as a one-shot sender in the sandbox, which sends only when given an argument of its own, so an ordinary test run never starts it. Its datagram to `127.0.0.1` must arrive, and its send to `127.0.0.2` must fail with `EPERM` from the send itself, not from setting up its socket. That address is on loopback, so the check's own packets cannot leave the Mac.
- On Linux these tests are ignored unless they run under `scripts/netns-run.sh`, as the `network` CI job does. The script makes a namespace for the tests and one for the CLI, joined by a veth link. Before a test opens a socket, it checks that each namespace has only loopback and its end of that link, that each end's namespace ID names the other namespace, that both are owned by the tests' own user namespace (both resolved with util-linux `lsns`, 2.38 or later), and that neither has a default route in any routing table. It then runs the CLI only through a handle to the namespace it checked. The script needs unprivileged user namespaces and the `veth` module.

The tests that serve an image bind UDP 69 and are ignored by default. On macOS they need root. On Linux, run them without root in the namespaces. The namespaces have no internet route, so fetch and build first:

```sh
cargo fetch --locked
cargo test -p ambient-weather-observerip-firmware-updater --test cli --no-run
scripts/netns-run.sh cargo test --offline -p ambient-weather-observerip-firmware-updater \
    --test cli -- --include-ignored --skip tftp_clients
```

Set `OBSERVERIP_NETNS_NETEM` to netem parameters to impair the link between the namespaces. The run then fails if either netem queue carried no packets. `tftp_clients` runs real TFTP clients against the CLI. Name them in `OBSERVERIP_INTEROP_CLIENTS`, for example `curl,tftp-hpa,atftp,busybox`. A named client reaches the CLI through a relay that records its read request and checks that it acknowledged the last block. The relay stays until the CLI exits, so a client may exit right after its last ACK. Each client must exit successfully on its own and write every byte, and the CLI must report completion. curl runs with `--disable`, so a `.curlrc` cannot change the options it asks for, and with `--noproxy '*'`, so a proxy variable cannot send it elsewhere. A named client must ask for `peer-request.bin` in octet mode. The options each client must ask for are checked in any order, and other well-formed options are allowed. A malformed read request fails the run: one longer than 512 bytes, with a field that is not printable ASCII, an empty file name, mode, option name or value, or an option named twice in any case. Or give a command in `OBSERVERIP_INTEROP_COMMAND`. It runs with `sh -c` in a directory of its own, with the CLI's address as `$1`, port 69 as `$2`, the file name to write as `$3`, and as `$4` the name of a file that appears in its directory once the CLI has exited. It keeps running after the CLI exits, up to its limit, so it may write its file after its last ACK. `scripts/tftp-interop-manual.sh` runs U-Boot's `tftpboot` in QEMU that way. Its `UBOOT_BIOS` and `UBOOT_QEMU` may be paths relative to the repository root, or for QEMU a name on `PATH`. The CI workflow shows each client's name and the packages it needs.

The CLI and simulator use Ephyra as a test dependency. Run `cargo test --bin observerip update::tests::session` for the TFTP read session or `cargo test -p observerip-sim --test flash` for the flash commands. Both use fixed seeds. Set `EPHYRA_TESTS` and `EPHYRA_SEED` to try more cases, or use the `EPHYRA_REPLAY` value from a failure to repeat it.

`fuzz/` holds cargo-fuzz targets for the packet parsers. The targets check the parsers' properties against the CLI's own source. This separate crate needs nightly. CI runs each target for 30 s.

```sh
cargo +nightly fuzz run read_reply -- -max_total_time=300
```

The tests for `src/tftp.rs` and `src/asix.rs` were checked with `cargo mutants --file src/tftp.rs --file src/asix.rs`. The binary tests share fixed ports, so use `-j 1`, or add `-j 4 -- --bin observerip` to run only the unit tests in parallel. Those runs left out the ignored tests, which bind UDP 69. Two mutants in `src/tftp.rs` originally survived. Changing the DATA buffer's `+` to `*` only makes the buffer larger. The read session tests now catch the other change, replacing `<` with `<=` at the resend deadline. A controlled clock places ACKs one nanosecond before, exactly at and one nanosecond after the deadline.

[Porting notes](PORTING.md) · [ObserverIP UDP protocol reference](docs/ObserverIP-UDP-Reference.md) · [Firmware simulator](docs/ObserverIP-Simulator.md) · [Glossary](GLOSSARY.md)
