# ObserverIP simulator

`observerip-sim` runs the unmodified ObserverIP 4.6.2 image, instruction by instruction, on a model of the ASIX AX11015. It boots from reset, prints the firmware console, stores and reloads the module configuration, and reaches the firmware's main loop. With `--forward`, the module joins a [virtual LAN](#networking), takes a DHCP lease and serves its web pages to a browser on the host. With `--forward-udp`, host programs such as the `observerip` CLI reach its ASIX UDP ports. The RF receiver and firmware updates are not modeled, so the live data page shows no sensor readings.

The model uses the [ASIX AX11015 datasheet (v1.09)](https://www.asix.com.tw/en/support/download/file/987) and the image itself as references. Some startup accesses use the register stubs described below. An unsupported access outside those stubs stops the run with the instruction address and the resource involved.

## Run

```sh
cargo build --release -p observerip-sim
target/release/observerip-sim run WH26x2_v4.6.2_0xB064B0E2.bin --flash-state module.flash
```

The firmware's UART0 console goes to stdout. The run summary and stops go to stderr. With `--flash-state`, the simulator saves complete flash states during and after the run and uses private file permissions on macOS and Linux. Each save replaces the destination atomically. If two runs write to the same path, the last successful save takes precedence. Start a fresh boot from an existing flash state by passing its path and leaving out the firmware argument.

### Serve the web pages

```sh
target/release/observerip-sim run --flash-state module.flash --forward 8080:80
```

Forwarding needs the module to take its address from the virtual router over DHCP. A flash state whose saved network settings use a static IP address boots and starts its web server, but the router forwards nothing to it.

Then open `http://127.0.0.1:8080/livedata.htm`. The run keeps to real time and has no instruction limit, so stop it with Ctrl-C. Ctrl-C ends the run the way an instruction limit does: it saves the flash state and prints the trace and summary. A second Ctrl-C quits at once, without saving. The virtual router's events, such as the lease and each forwarded connection, go to stderr:

```text
observerip-sim: forwarding 127.0.0.1:8080 to module port 80
observerip-sim: leased 192.168.0.100 to 00-00-00-00-00-00
observerip-sim: connection from 127.0.0.1:52144 to module port 80
observerip-sim: connection from 127.0.0.1:52144 closed after 516 ms of simulated time
```

The image asks for its lease about 6 s after reset and starts its web server about 12.4 s after reset. A connection that arrives before the lease is closed at once. A connection that the module resets, or that stops getting answers, ends with a reset on the host side too, and its stderr line says `reset` instead of `closed`. The firmware marks the end of an HTML page only by closing the connection, so a cut-off page must not look like a whole one.

### Upgrade an older flash state

An existing flash state boots the shim saved inside it. Use `upgrade-shim` to copy a state created with either earlier built-in shim, from before the FARM fix or from before the [watchdog reset handling](#boot-region), then pass the new path to `run`. A state with the current shim is refused.

```sh
target/release/observerip-sim upgrade-shim module.flash module-upgraded.flash
target/release/observerip-sim run --flash-state module-upgraded.flash
```

The upgrade checks the entire 16 KiB boot sector against the two known earlier shims, then replaces the whole sector with the current shim, padded with erased bytes. The copy retains the saved configuration, firmware and every other flash byte. The command keeps the source file and requires a new destination on a filesystem that supports hard links. It rejects custom loaders and states that already contain the fix.

### Run options

| Option | Effect |
| --- | --- |
| `--max-instructions N` | Stop after N retired instructions (default 100,000,000, or no limit with `--forward` or `--forward-udp`). Interrupt entry uses clocks and does not count against this limit. |
| `--clock-mhz 25\|50\|100` | The SYSCK_SEL pins (default 100) |
| `--boot-image PATH` | Use a real boot loader below `0x6000` instead of the built-in shim |
| `--break ADDR`, `--trace N` | Stop before ADDR and print the last N executed instructions or interrupt entries with registers |
| `--forward [HOST:]PORT:MODULE_PORT` | Attach the module to the virtual LAN and forward TCP connections to HOST:PORT (HOST defaults to `127.0.0.1`; brackets for IPv6) to MODULE_PORT on the module. Repeatable. Port 0 picks a free port, which the first stderr line reports. Keeps the run to real time. |
| `--forward-udp [HOST:]PORT:MODULE_PORT[:broadcast]` | Attach the module to the virtual LAN and relay datagrams sent to HOST:PORT to MODULE_PORT on the module, at its leased address or, with `:broadcast`, at `255.255.255.255`. HOST must be a specific address, not a wildcard such as `0.0.0.0`. The module's answers from MODULE_PORT come back to the sender from the forward it sent to, and answers from another port from a socket the relay opens at HOST, never from another forward. Repeatable. See [UDP forwards](#udp-forwards). Keeps the run to real time. |
| `--lan ROUTER/PREFIX` | The virtual router's address and prefix (default `192.168.0.1/24`). The module's lease is host 100 of that network. The whole network must lie inside a private range (RFC 1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) or the benchmarking range (RFC 2544: `198.18.0.0/15`), so `192.168.0.1/16` is accepted and `192.168.0.1/15` is not. Needs `--forward` or `--forward-udp`. |
| `--capture PATH` | Write every frame on the virtual LAN's wire, both ways, to PATH as a pcap file, which Wireshark and tcpdump read. Each frame's time is the simulated clock, from 0. PATH must not exist yet and cannot be the `--flash-state` file. It is created only once the run's other options are checked, the flash is loaded and every forward is bound, and it is removed again if the run still cannot start, so a run that cannot start leaves none. Needs `--forward` or `--forward-udp`. |
| `--mac XX-XX-XX-XX-XX-XX` | The MAC address the module finds in MACAR, written in the order its octets go on the wire (default all zero). See [The MAC address](#the-mac-address). |
| `--receive-ring-end skip\|fault\|drop\|halt` | What the TOE does with a received packet that does not fit before the end of its receive ring (default `skip`). See [The receive ring end](#the-receive-ring-end). |
| `--router-ack-delay MS` | The virtual router's delayed-acknowledgment timer for data the module sends on forwarded TCP connections, in milliseconds of simulated time (default 10, smoltcp's own; at most 4,294,967,295). In-order data that arrives while nothing is waiting to be acknowledged starts the timer, however much there is. The router acknowledges sooner with data or a window update of its own, at once when more in-order data arrives while the timer runs and the unacknowledged data then exceeds the module's maximum segment size (from its SYN), and at once for a segment that arrives out of order or fills a gap. 0 turns the timer off, so the router acknowledges in-order data whenever it next handles the wire, once for all the contiguous data that arrived since it last did. See [Why 4.6.2 serves Live Data slowly](ObserverIP-Live-Data-Stall-Investigation.md#why-462-serves-live-data-slowly). Needs `--forward`. |

When a retired instruction has an unmapped opcode or operand fetch, the trace shows the instruction address, unavailable program address, and post-step registers.

`observerip-sim dis <bin> <addr> [count]` disassembles mapped program bytes in FLAT mode. It reports the first unmapped address if an opcode or operand cannot be fetched. `info` prints the image's length, CRC-32 and entry address, and its header checksum with whether it holds. The checksum, the 16-bit word at file offset `0x10` (`0xF592` in 4.6.2), is the complement of the file's 16-bit ones' complement sum with that word zeroed, the same kind of checksum as the [configuration block](#configuration-block)'s. No instruction in the image addresses it directly. Whether the boot loader or IP Tools checks it is not established.

## First and second boot

On blank configuration flash, the first boot prints `Invalid configuration data!` and stores its defaults. The second boot from the same flash state accepts them. Without `--forward`, the Ethernet link is up but nothing answers, so both boots then continue:

```text
UART-0 init ok.
WH2600 Firmware-Version 4.6.2
DHCP init ok.
…
DHCP request... Failed to get IP address!
UDP broadcast init ok.
UDP unicast init ok.
HTTP init ok.
TCP data client init ok.
DNS Initial OK!
```

The main loop jumps from `0x02DD4E` back to `0x02DA80`. It runs while DHCP is still pending. The DNS and RF initialization messages provide separate checkpoints later in the run. On the virtual LAN the DHCP line reads `DHCP request... IP: 192.168.0.100` instead.

## Boot region

The image starts at `0x6000`. Flash below it holds the vendor boot loader, which the image files do not contain. The simulator fills it with a built-in **boot shim** that provides only what the image uses:

| Need | Evidence | Shim |
| --- | --- | --- |
| Reset | The core starts in LARGE mode at `0x0000`, and the image's reset jump at `0x601F` is a FLAT `LJMP`. The simulator keeps CSREPR.FARM across a watchdog reset if the configuration store had set it | `CSREPR.FARM=0; TA=AA,55; ACON=02`, then `LJMP 0x000090` |
| Watchdog reset | The image can recover from a watchdog reset only if the watchdog reset is off when it starts; see [Watchdog recovery](#watchdog-recovery) | At `0x0090`: if WDCON.WTRF is set, `TA=AA,55; CLR EWT`, keeping WTRF. Then `LJMP 0x00601F` |
| Interrupt vectors | Hardware vectors to `0x03 + 8·i` (Table 18); the image's handlers sit at `0x6020 + v` | `LJMP 0x6020+v` for the vectors in the table below |
| INT2 (DMA) | The datasheet requires the INT2 routine in program SRAM (§4.6.2) | Grants the bus (`DBAR.BUS_GR`) and waits for `BUS_REQ` to clear |
| Configuration store | See [Configuration block](#configuration-block) | Erases SA1 and programs the block at `0x4000` |
| Other vectors | No handler in the image | The undefined opcode `0xA5`: taking one stops the run |

| Image slot | Vector | Handler, and the registers that identify it |
| --- | --- | --- |
| `0x6023` | INT0 `0x03` | — |
| `0x6033` | INT1 `0x13` | — |
| `0x6043` | UART0 `0x23` | `0x03E62A`: SBUF0 and SCON0 |
| `0x606B` | INT4 `0x4B` | `0x04996D`: PISS1R and PISS2R |
| `0x6073` | INT5 `0x53` | `0x049FA2`: EIF, EIE.3 and SDSTSR |
| `0x607B` | INT6 `0x5B` | `0x04DF52`: EIF and PCON |
| `0x6083` | Watchdog `0x63` | `0x04F485`: WDCON, TA and EIE.5 |

A real loader, once available, replaces the shim with `--boot-image`. The vendor's firmware update needs one, because the image contains no TFTP client.

## Configuration block

The image keeps its configuration in flash sector SA1, `0x4000–0x5FFF` (Table 11): SA0 is the loader that the hardware mirrors into program SRAM, and the image starts at SA2.

- **Read.** The routine at `0x039E05` (called at `0x04AF9A`) reads the 0x14C-byte block from `CODE 0x004000` through the generic code-pointer loader at `0x006771`. The block is valid when its 16-bit ones' complement sum, its own checksum included, is `0xFFFF` (`0x02FACC`, called at `0x039FCF`), and its length word at offset 2 is `0x014C` (`0x039FEC`). The checksum at offset 0 is the complement of the sum of the rest, which the save at `0x04FDAF` computes with the same routine. `observerip_sim::config` has the same check.
- **Write.** When the block is invalid, the image builds defaults in xDATA, then calls code `0x003F00` through a far pointer (`0x044977`). It passes a Keil generic pointer to the block in R3:R2:R1 (type `0x01`, xDATA) and the length in R4:R5. If R7 comes back 0, it prints `Failed to program Configration Data!!`.
- **Who writes flash.** The image never sets PCON.PWE, so this loader entry is its only way to write flash.

The shim's version of `0x003F00` runs from program SRAM with interrupts off. It erases SA1 and programs the block byte by byte, with the §4.6.4 command sequences and Data# Polling (Figure 59). It returns 1 once every byte reads back. The stored defaults include fields the image itself does not show on the console: 192.168.0.3, 255.255.255.0, 192.168.0.1, 192.168.0.2 and the file name `wh2602USA_v4.6.bin`. They look like the loader's update settings.

## Hardware model

| Block | Source | Modeled |
| --- | --- | --- |
| CPU | §4.4, FLAT and LARGE instruction lengths | The 1T 80390 core: dual DPTR, `MOVX @Ri` through MXAX, timed access, two-level interrupt priority, flash wait states |
| Memory | §4.6.3–4.6.4 | 16 KB writable program SRAM mirrored from flash at boot and reboot, 512 KB flash, FARM remap, 32 KB xDATA |
| Flash commands | Tables 11–13 | Byte program (clears bits only), sector and chip erase, reset; each completes at once |
| Timers 0–2 | §4.11.1–4.11.3 | Modes 0–3, Timer 2 auto-reload, capture and baud generation |
| Millisecond timer | §4.7.3, §4.11.4, Table 27 | MSTR through DCIR/DDR, SDSTSR, INT5 |
| UART0/1 | §4.12 | Modes 0–3 timing; UART0 goes to stdout |
| Watchdog | §4.9 | Intervals, WDIF interrupt, reset 512 clocks later, timed access |
| Resets | §4.2, Figures 50 and 52, Table 9, §4.9.3 | Every reset restores the modeled core-related registers, including the interrupt controls, P0–P3, Timers 0–2 and UART0/1. WDCON follows the watchdog exceptions described below. SW_RST and SW_RBT also reset CSREPR, the millisecond timer and the other startup peripheral stubs. SW_RBT takes effect one instruction after the write. |
| Ethernet PHY | §4.16 | EPCR/EPDR register access and auto-negotiation to 100 Mb/s full duplex while powered. While PCR.IPRL holds it in reset it has no link; releasing it restores its reset values and negotiates again |
| Ethernet MAC | §4.15 | MCIR/MDR registers, address filter (MACAR, broadcast, multicast hash, promiscuous), 8 KB receive buffer with pause or drop when full, transmission while RCR.SO is set, padding to 60 bytes, link sampling every 200 ms into WPLS and INT4. MACAR's most significant byte is the first octet on the wire. |
| TCP/IP offload engine | §4.14 | TCIR/TDR registers, ARP cache SRAM, transparent-mode RPBR and TPBR rings through the BDP, IPv4/TCP/UDP/ICMP/IGMP checksum checking (TCSR, TL4CR.DPCE) and insertion (TL4CR.EHCI), with UDP checksums over the UDP length (RFC 768), TSR/TIER interrupts, RPR and SP. PPPoE frames other than IPv4 sessions pass as Non-IP packets (Figure 110) |
| DMA arbitration | §4.6.2 | TOE and software DMA requests raise INT2 and DBAR.BUS_REQ; the transfers run when software sets BUS_GR |
| Software DMA | §4.7.3 | SDSSAR/SDTSAR/SDBCR/SDCSR, ring-aware source (SAIR) and target (TAIT), SDSTSR.SDC and INT5. GO, FS, SAIR and TAIT accept only 1s, and DMAERR ignores writes (p.114) |
| Peripheral interrupts | §4.5, p.124 | PISS1R (ETH_INT, TOE_INT) and PISS2R behind INT4 |

ASIX §4.9 describes a watchdog reset of the CPU core. Figure 50 shows software resets driving `system_rst_n`. The simulator uses the modeled registers that Table 9 classifies as core-related to define its watchdog reset boundary. Figure 52 draws a narrower processor block with peripherals on the SFR bus, so the exact reset behavior of those registers on hardware remains unverified.

The startup stubs retain GPIO port latch values for P0–P3 and byte values for the I²C command and data registers. Each data register holds its last written byte. In the simulator, every reset restores the port latches to `0xFF` (datasheet p. 165), so `MOVX @R0`/`@R1` uses page `0xFF` until P2 is written. Power-on, software reset and reboot also restore the I²C stubs to `0x00` (p. 231), and the MAC, TOE, DMA bus grant and software DMA to their reset state. A watchdog reset preserves them. These stubs supply no GPIO pin behavior or I²C transactions. Requests to enter STOP or power management mode (PMM) stop with a PCON diagnostic.

The image programs MSTR once, to `0x900A`: an interrupt every 10 ms that advances a 32-bit tick count at xDATA `0x471B` (`0x049FD7`).

The simulator preserves internal RAM, xDATA, flash and modeled Ethernet PHY state across software reset, software reboot and watchdog reset. Software reboot additionally reloads program SRAM from flash. The image relies on xDATA retention when it sets `0x44D9` before writing CSREPR.SW_RST at `0x04F121`.

A watchdog reset sets WDCON.WTRF and keeps EWT enabled, while software resets preserve WTRF and clear EWT. The corrected shim restores the image mapping so startup can begin even when FARM was set.

### Watchdog recovery

The 4.6.2 image turns a watchdog reset into a software reboot. At `0x03FFA0`, CPU initialization (called from `0x02D9AB`) tests WTRF. If it is set, the image writes CSREPR.SW_RBT at `0x03FFA3` and clears WTRF at `0x03FFA6`. The image arms the watchdog only afterwards, at `0x02DA7C`: CKCON.WD = 11 (2^26 clocks), EWT set, EWDI clear. Its main loop restarts the watchdog at `0x02DD4A`, and that call also clears WDIF and WTRF (`0x04FDEA`). Its other reboot requests go through the SW_RBT helper at `0x00606F`, which has eight call sites. Three of them are traced: the [Automatic Restart](#automatic-restart) at `0x0493A9` and `0x0493D4`, and the HTTP TIMEOUT reboot at `0x00F38C`, which follows only a first Live Data response after boot that stays unfinished for 15 s (see [the Live Data investigation](ObserverIP-Live-Data-Stall-Investigation.md#two-ways-the-image-reboots-itself)).

Reaching the WTRF check takes about 2.28 million clocks from reset in the simulator, at 25, 50 and 100 MHz alike. The 32 KiB xDATA clear at `0x009A6C` alone takes 1,348,960. A watchdog reset leaves EWT set and returns CKCON to `0x07`, so the watchdog sets WDIF again 131,072 clocks later and resets the CPU 512 clocks after that (§4.9.3, CKCON). With nothing turning the watchdog reset off, the image is reset again inside its xDATA clear, every time. Its recovery can work only if the watchdog reset is off when it starts. The image's own entry code doesn't touch the watchdog, so whatever runs before it must turn it off. On hardware that is the vendor boot loader, whose handling is unknown. The shim clears EWT when WTRF is set, which is the least the image needs. It keeps WTRF so the image can see it.

The datasheet does not say how soon a SW_RBT write takes effect. Applied at once, the reboot skips the image's `CLR WTRF`. WTRF survives every reset except the reset pin, so the image then reboots forever. In a test that ran 80 million instructions, it rebooted 471 times and never reached its main loop. The simulator applies SW_RBT after the next instruction, so the image's own clear runs. Interrupt entries don't count as that instruction. Any other reset in the meantime replaces the reboot, and so does a watchdog time-out during the SW_RBT write itself. Clearing EWT in the shim and the one-instruction delay are the project's rulings, not datasheet facts. With both, a watchdog reset costs one software reboot. With no traffic during the reboot, the image then boots normally and arms the watchdog again. Under load it does not get that far: the router still holds the lease, so it forwards new connections while the rebooted image waits for DHCP, and the image answers one with a transmit record of length 0, which stops the run. So does a router FIN that the module has not acknowledged at the reset, through the router's retransmissions of it (see [Open questions](#open-questions)).

## Networking

### The virtual LAN

`--forward` or `--forward-udp` connects the module's MAC to a two-port virtual switch. On the other port is a virtual router built from [smoltcp](https://github.com/smoltcp-rs/smoltcp):

| Virtual router | Value |
| --- | --- |
| Address | `192.168.0.1/24`, the image's default gateway, or the `--lan` address. Hardware address `02-00-00-00-00-01` |
| DHCP | Leases `192.168.0.100` (host 100 of the `--lan` network) for 24 hours of simulated time to the first client, with subnet mask, router and DNS server (the router itself). Renewals extend the lease; without one it expires, and forwarding stops until the module leases again. An ACK to a client that already has its address goes to that address; other replies are broadcast. |
| Services | ARP and ping. Nothing listens on port 53, so the image's DNS queries go unanswered. A UDP datagram to a router port that no forward uses gets an ICMP port unreachable, unless it went to a broadcast address. |
| Uplink | None. Frames for any other address go nowhere, so uploads never leave the host. |
| Port forwards | Each host connection to a forwarded port becomes a virtual router connection to the module. Each direction closes on its own: a side that has finished sending still receives, and its FIN reaches the other side once the bytes before it have. When either side resets, the router attempts to reset the other. After 30 s without a packet from the module, the router aborts the connection and attempts to reset it. A router socket is freed once the router is done with the host connection and smoltcp is done with the socket. A closed one whose reset is still pending is freed once the reset goes out, or after 1 s of simulated time if it can't, because the module isn't answering ARP. Each forwarded port accepts up to 8 connections per poll. |
| UDP forwards | See [UDP forwards](#udp-forwards). |

The CLI and both firmware test stations share the same runner. It schedules the first LAN poll after the first successful step, then one simulated millisecond from each actual poll. A step that crosses the deadline gets one poll. A fault skips polling. TCP timers use the same simulated clock across resets. Only the CLI with forwarding and the paced Live Data station wait for host time. The run sleeps whenever simulated time gets more than 5 ms ahead of real time, so the firmware's timeouts match the browser's. A run that falls more than 5 ms behind, because it cannot keep up or the computer is busy, carries on from there. It does not run faster than real time to catch up, which would shorten the delays that host programs measure. Each ended connection's line on stderr gives how long it lasted in simulated time, from when the router accepted it until both sides had finished sending or it was reset. "Closed" means the router shut down the write half of its connection to the host after the module's FIN, so the host reads EOF, and queued the host's FIN toward the module. The host's last bytes and its FIN may not have gone out to the module yet, or been acknowledged.

### UDP forwards

`--forward-udp` binds a host UDP socket and relays each datagram that arrives there into the LAN, from the router to the module port: at the module's leased address, or at `255.255.255.255` in a frame to every station with `:broadcast`. Before the module has its lease, the router drops host datagrams and says so on stderr. It also drops one too long for a single Ethernet frame, because it doesn't fragment.

The router sends each host program's datagrams to each forward from a router port of its own for that program and forward: the program's own source port, unless another mapping already has it, and otherwise a free port from 49152 up. A datagram the module sends to that router port, unicast or broadcast, goes back to that program. When it comes from the module port of the forward the program sent to, it leaves the host from that forward, so the program hears the answer from the address and port it sent to, as through a port forward. A forward such as `127.0.0.1:5000:25122` therefore answers from `127.0.0.1:5000`. When it comes from another module port, it leaves from a host socket the relay opens at the same host address, on the module's port or on a free port if that one is taken, as it is when another forward holds it. It never leaves from another forward, even one for that module port: the program's datagrams to each forward keep a router port of their own for that program and forward, whichever forward it sent to first. The program's datagrams to the opened socket go to that module port from the same router port, so the module sees one peer. A socket that another exchange of the same program already uses is not shared: the relay opens another. That is why a forward needs a specific host address: a wildcard bind would not say which address to answer from. A program's router port, and a host socket the relay opened, close after 120 s of simulated time with no datagram either way. The forwards themselves stay open. Each host socket hands the router at most 32 datagrams per poll.

The wire holds at most 64 frames for a module that has stopped taking them. Past that, the router keeps what it has to send in its sockets, and a forward drops datagrams, saying so on stderr, once its router port's queue of 32 is full. A frame the router makes in passing, such as an ARP or DHCP reply, is lost while the wire is full.

The image answers a Search with a broadcast to the request's source port (see the [UDP reference](ObserverIP-UDP-Reference.md#asix-discovery)), so the CLI's discovery works through one `--forward-udp` alone, on loopback:

```sh
target/release/observerip-sim run WH26x2_v4.6.2_0xB064B0E2.bin --mac 00-0E-C6-00-00-01 \
    --lan 198.18.0.1/24 --forward-udp 127.0.0.1:25122:25122:broadcast
observerip discover --broadcast 127.0.0.1
```

An update is different. The CLI sends its Upgrade request to the address inside the Search reply, and gives its own address to the module as the TFTP server, so the virtual LAN has to be reachable at its own addresses from the host. The `asix_cli` update test gets them only on Linux, in the network namespace of `scripts/netns-run.sh`, which has `198.18.0.1` and `198.18.0.100` on its loopback and nothing that reaches a real LAN (see [Verification](#verification)).

Never point the CLI at the default `192.168.0.100` from the host: that address may belong to a device on a real LAN.

### What the image does

The image drives the TOE in transparent mode: whole Ethernet frames pass through, its own uIP stack handles ARP and TCP, and the TOE checks and inserts the checksums (`TL2CR = 0xAA`, `TL4CR = 0x0B`). Its Buffer Descriptor Page is at xDATA `0x5700`, with a 24-page receive ring at `0x5800–0x6FFF` and a 16-page transmit ring at `0x7000–0x7FFF`. The main loop at `0x04683A` dequeues received packets until the receive ring is empty (`0x0354C9`). Sending a packet waits for TL4CMR.SP to clear, then sets it again (`0x04E371`). The INT4 handler at `0x04996D` reads PISS1R and services the link (`0x04F53F`) and TOE (`0x04F060`) events.

The image's web server serves four connections at a time. While four are open, it accepts a further connection and then resets it without a response. Through the virtual router, the host program sees the connection close instead.

The image keeps one flight of TCP data unacknowledged at a time, and copies each segment byte by byte out of flash (`0x03AB21`), so a Live Data page takes about 34 round trips and about 0.2 s of the module's time. See [Why 4.6.2 serves Live Data slowly](ObserverIP-Live-Data-Stall-Investigation.md#why-462-serves-live-data-slowly).

### Automatic Restart

The virtual LAN reaches no upload server, so the image's Automatic Restart reboots the module about 20 minutes after power-on, at 1,212.8 s of simulated time. Once a second, the routine at `0x049347` checks how long the upload server has been silent. After 20 minutes without a response, or none in the 20 minutes since power-on, it prints `Info:<The server did not respond for more than 20 minute>` or `Info:<No server overresponse was received 20 minutes after power-on>` and requests a software reboot (`0x0493A9`, `0x0493D4`). The web server is back about 12.4 s later. A new connection forwarded to the rebooted image before it has its lease again stops the run, as described in [Open questions](#open-questions) under transmit records of length 0, so keep host programs from connecting during that window.

### The MAC address

The image never writes MACAR during startup: it reads the MAC address from it at `0x034BCA`. It copies the address into its network record, with no check for an all-zero address and no other source to fall back on. Neither Ghidra nor a byte search finds a caller for its only MACAR write, at `0x04961D`. On a real module, something that runs before the image has loaded it with the module's ASIX-assigned address (`00-0E-C6-…`): the configuration EEPROM's Node ID (Table 6), or the vendor boot loader. Neither IP Tools can set a MAC address. Both log the address from the boot loader's BOOTP request, so the module has it before the image runs. Which of the two loads it, and where the address is stored, is not known.

The image talks to two I²C devices:
- **The configuration EEPROM's address.** At wire address `0xA0`, the 7-bit `0x50` that the hardware loader reads, it keeps its own data at offsets `0x44`–`0x61`. That range is inside Table 6's area for software settings (`0x30`–`0x7F`). The reads go through `0x04DC1E` and the writes through `0x04589E`. Neither touches the Node ID at `0x06`–`0x0B`.
- **A real-time clock.** At wire address `0x64`, it reads seven BCD registers (`0x036BD7`).

The simulator loads no EEPROM, so MACAR reads 0 and the module uses `00-00-00-00-00-00` unless `--mac` sets an address. The address survives every reset, as an EEPROM-loaded one does ("Reset value is determined by the I2C EEPROM"). The virtual LAN works with the all-zero address. A real network would not.

MACAR holds the address with its first octet in NODE_ADDR 5, the most significant byte. The image reads MDR least significant byte first, as §4.15 specifies, into the end of a buffer (`0x04B567`), then sends that buffer from its start as its own address. The datasheet's unicast filtering figure instead pairs NODE_ADDR 0 with the first octet received. That reading would make a real module reject frames addressed to it, because the image does not enable RCR.PRO.

### The receive ring end

The image clears TL4CR.ERCB, so every received packet must be stored contiguously in the receive ring (§4.14). The datasheet does not say what the TOE does with a packet that does not fit between RTPR and the ring's last page. `--receive-ring-end` selects a behavior. A packet that needs more pages than are free waits for room first (TSR.RPBRF), whatever the setting.

| Value | Behavior |
| --- | --- |
| `skip` (default) | Write a zero-length record from RTPR to the ring's end whose next-packet pointer is the ring's start, then store the packet at the start. The image frees zero-length records without handing them on (`0x0355CD`). If the pages left after the record cannot hold the packet, the record goes out alone and the packet waits, as it does for a full ring. |
| `fault` | Stop the run. |
| `drop` | Drop the packet and leave RTPR where it is. |
| `halt` | Stop receiving as if the ring were full (TSR.RPBRF) until software sets TL4CMR.RPR. |

In the runs in [Comparing with a real module](#comparing-with-a-real-module), a real module answered every request whatever its size, where the simulator with `fault`, `drop` or `halt` failed some. That argues against those three for 4.6.2 under that workload. It doesn't prove what the TOE does: the probe can't see the module's ring, so it can't show that those runs reached the ring's end. A TOE that stored the packet across the ring's end, as if ERCB were set, also served every request in a trial build of the simulator. Such a TOE would break §4.14's rule that packets are stored contiguously, so the simulator does not offer it.

### What stops the run

These cases stop with a fault, because the datasheet does not say what the hardware does or because the image never uses them:

- TOE non-transparent mode, VLAN tags, SNAP, PPPoE transmit, and received IPv4 in a PPPoE session.
- A transmit record shorter than an Ethernet header or longer than a frame, or whose next-packet pointer is outside the transmit ring. The datasheet defines Length only as the frame's size in bytes.
- A UDP length field shorter than the UDP header or longer than the IPv4 payload.
- A transmit while RCR.SO stops the MAC, and an MII access to the embedded PHY while PCR.IPRL holds it in reset.
- With `--receive-ring-end fault`, a received packet that does not fit before the end of the receive ring while TL4CR.ERCB is clear (`receive packet past REPP with TL4CR.ERCB clear`).
- The MAC's packet buffer debug access (RTSCR, RTSDR).
- Software DMA requests that end in DMAERR: a count of 0, equal or overlapping blocks, or a ring-aware address outside its ring. For a ring-aware transfer, the overlap check uses the bytes the transfer reads and writes after wrapping.

### Load

The receive loop at `0x04683A` returns to the main loop, where the image restarts the watchdog (`0x04FDEA`), only when the receive ring is empty. The image does not enable the watchdog interrupt (EIE.5), and the watchdog interval is 2^26 clocks (0.67 s at 100 MHz). A test harness that answers the module instantly in simulated time can keep the ring busy for that long, and the watchdog then resets the module. Clients that keep to real time do not. In the runs in [Comparing with a real module](#comparing-with-a-real-module), up to 16 concurrent page loads left both the simulated module and a real one serving, and bursts of six different pages at once, as a browser sends, left the simulated module serving.

### Comparing with a real module

`observerip-probe` measures any ObserverIP web server, simulated or real, with `GET` requests for one page that has no query, so it never changes the module's settings:

```sh
target/release/observerip-probe timing http://192.168.0.50          # 10 fetches of /livedata.htm, one at a time
target/release/observerip-probe sweep http://192.168.0.50           # requests filling 1 to 5 receive ring pages
target/release/observerip-probe load http://192.168.0.50 --max-concurrency 16 --rounds 20
target/release/observerip-probe sweep http://127.0.0.1:8080         # the same against a simulator run with --forward 8080:80
```

The sweep sends its five request sizes in a different order each round. On a quiet network a fixed order can keep landing requests on the same few ring positions and might never reach the ring's end. The load test first checks that the page is served, then raises the number of concurrent requests and checks after each level that the page is still served. If it is not, the probe waits up to 120 s for it to come back.

A request counts as served only with a whole response: the end of the headers, exactly the body bytes a `Content-Length` gives, an HTML body that ends in `</html>` with or without one (the firmware marks the end of a page only by closing the connection), and for `/livedata.htm` the Live Data title. A body is HTML when its media type is `text/html` in any case, and `/livedata.htm` is HTML whatever its type. Each request gets 30 s from connecting to its last byte. Failures are grouped by error or HTTP status, with their real durations. The sweep builds all five requests before sending any, and stops with an error when the host and page make a request too long for the smallest size. The ring pages it reports per size are an estimate, for a request that arrives in one segment.

One real module running 4.6.2 on a home LAN, measured from one macOS host in one session, compared with the simulator at 100 MHz with the default `--receive-ring-end skip`. Other firmware, networks or loads may behave differently:

| Test | Real module | Simulator |
| --- | --- | --- |
| `timing`: first byte, median | 37 ms | 17 ms |
| `timing`: whole page, median | 883 ms | 514 ms |
| `sweep`, 24 rounds and 12 rounds | 120 of 120 served, none slow | 60 of 60 served, each in 518–526 ms of simulated time |
| `load`: 1, 2 and 4 at once, 20 rounds each | All served | All served |
| `load`: 8 at once, 20 rounds | 80 of 160 served; the rest reset after 90–180 ms | 80 of 160 served; the rest closed after 62–85 ms |
| `load`: 16 at once, 20 rounds | 80 of 320 served; the rest reset after 127–1,098 ms | 80 of 320 served; the rest closed after 74–151 ms |
| After `load` | Still served | Still served |

The same sweep against the other ring-end behaviors in the simulator:

| `--receive-ring-end` | 12 rounds of `sweep` |
| --- | --- |
| `fault` | The run stops in round 2, at a 5-page request |
| `drop` | 2 requests fail and 2 take up to 7.5 s, waiting for other traffic to move RTPR past the ring's end |
| `halt` | The module stops answering in round 2, and watchdog resets follow |

Times differ between the two columns for reasons other than the CPU. The module's peer is macOS on a real LAN in one column and the virtual router in the other. A later packet capture from the same Mac over Wi-Fi found that its Wi-Fi went quiet for about 100 ms a few times during each load, and that each round trip over it took several milliseconds longer than through the virtual router (see [Live Data loads captured on 18 December](ObserverIP-Live-Data-Stall-Investigation.md#live-data-loads-captured-on-18-december)). The clock speed makes only a small difference to the simulator's medians: the first byte takes 19, 18 and 17 ms, and the whole page 556, 539 and 521 ms, at 25, 50 and 100 MHz. Those differences are far smaller than the gap to the real module, so these timings do not settle the [system clock](#board-facts). They are small because the image sets the flash wait states for each clock so that a program byte always takes 80 ns, and most of a page's time is flash fetches and waiting for acknowledgments.

## Board facts

| Fact | Model | Evidence |
| --- | --- | --- |
| System clock | 100 MHz | `docs/DEVICE.md` reports the 100 MHz part. The image supports all three settings. It reads CSREPR.SCS at `0x03FEF5`, `0x03FF40`, `0x043677` and `0x04D986`. From it the image derives:<br>• CKCON = 1, and the program-memory wait states WTST. With CSREPR.4 (PMS) clear, as here, WTST is 1, 3 and 7 at 25, 50 and 100 MHz (`0x03FF75`, `0x03FF66`, `0x03FF57`, through the table at `0x03FF4A`), so a program byte takes 80 ns at each clock. With PMS set, WTST would be 0, 0 and 1 (`0x03FF2A`, `0x03FF1B`, `0x03FF0C`).<br>• the clock in MHz, at xDATA `0x4720` (`0x04A40C`), which scales its timer constants (`0x04A460`, `0x0476FE`)<br>• the I²C prescaler<br>CSREPR.SCS reports the SYSCK_SEL pins (p.100), but the image neither prints nor serves it, and page timing doesn't reveal it, so the board's setting is not confirmed. |
| PMS (external program SRAM) | 0 | `docs/DEVICE.md`: no memory outside the chip |
| ICD (boot-time I2C EEPROM) | 1, disabled | No EEPROM is loaded at boot, so TSIAR and TSMR read 0 and MACAR holds `--mac`. A real module starts the image with its MAC address in MACAR, which the EEPROM or the vendor boot loader puts there. |

## Verification

The default suite uses small boot programs to check the step that applies a reboot. If that instruction also faults, the runner records both effects. The CLI prints the fault and omits the reboot line in that case. A reboot on an earlier step gets its own line. These tests also cover trace order, UART output and the final flash save.

The [TCP observation helpers](../simulator/observerip-sim/tests/support/tcp.rs) match both endpoints and the direction of each segment within one boot. They keep the order of frames seen in the same poll. This lets the split POST test reconstruct the bytes that arrived before the module reset the connection. The Live Data test checks that the MAC accepted the router’s FIN before the firmware reached the end callback for that connection. A frame offered while the MAC was paused counts only when the MAC later accepts it.

The firmware suite uses the local image and loopback clients.

```sh
OBSERVERIP_FIRMWARE=/path/to/WH26x2_v4.6.2_0xB064B0E2.bin \
    cargo test --release -p observerip-sim -- --include-ignored --skip the_cli
```

`asix_cli` runs the workspace's CLI against the simulator, and only where the CLI cannot reach a real LAN. On macOS its discovery test runs the CLI in the sandbox from `scripts/localhost-only.sb`, and its update test refuses to run. On Linux both run in the namespaces of `scripts/netns-run.sh`, which have no internet route, so fetch and build first:

```sh
cargo fetch --locked
cargo build --release --locked --bin observerip
cargo test --release -p observerip-sim --test asix_cli --no-run
OBSERVERIP_FIRMWARE=/path/to/WH26x2_v4.6.2_0xB064B0E2.bin \
    OBSERVERIP_CLI="$PWD/target/release/observerip" \
    scripts/netns-run.sh cargo test --offline --release -p observerip-sim \
    --test asix_cli -- --include-ignored
```

| Test | Checks |
| --- | --- |
| `firmware_boot` | Executes the main-loop back edge and verifies a UART interrupt trace. Cold and warm CLI boots at 25, 50, and 100 MHz reach service initialization, accept saved configuration on the second boot, and preserve the loaded firmware bytes. After a watchdog reset at 25 and 100 MHz, the image reboots once and returns to its main loop with the watchdog armed and WTRF clear. |
| `ucsim_lockstep` | From the firmware's FLAT entry, compares PC, the active R0–R7 bank, A, B, SP, both DPTRs, and PSW excluding parity against µCsim 0.9.9's DS390F model after each of 169,357 instructions. Compares internal RAM and xDATA at the handoff, then checks the simulator's jump to `0x02D8EC`. |
| `ucsim_differential` | 40 seeds of random instruction sequences match µCsim step by step |
| `asix_udp` | An in-process boot with `--mac 00-0E-C6-00-00-01` answers each Search, unicast or broadcast and from source port 25120 or 40000, with one broadcast from port 25122 to the request's source port. Its payload equals `tests/fixtures/search-reply-4.6.2.bin`, which the CLI's own tests also read. |
| `asix_upgrade` | In-process boots send the CLI's **Upgrade request** (`tests/fixtures/upgrade-request-4.6.2.bin`) and damaged copies of it. The image answers with the request as type `0x06`, saves the host address and at most 63 bytes of the file name in a valid configuration block, changes no other field, marks internal RAM `0x31` with `asix`, reboots by software, and reads the block back from flash after the reboot: the test clears the RAM copy first. It ignores a request for another MAC address, with another signature, of 32, 9 or 194 bytes, or a 164-byte one to UDP 25122. A sweep sends one template per port with byte `0x08` set to every value but five: the 164-byte Upgrade request on UDP 25124, without `0x00`, `0x05`, `0x08`, `0x0B` and `0x10`, and the 193-byte Search reply on UDP 25122, without `0x00`, `0x02`, `0x05`, `0x08` and `0x0B`. On UDP 25124 that includes a 164-byte Set, shorter than Set takes, and type `0x12`, which has a handler. No test sends Search to UDP 25124, or Set, Reset or Reboot to UDP 25122. For the sweep's templates: nothing to the requester's port, no ASIX datagram to any port, no reboot or flash write, then or in the 300 ms after. It takes a request with another name, a broadcast one, and one of 33 bytes. Every answer goes from the module's address and the listener's port to the request's source. A Set request changes the TFTP server and file name in its answer, RAM and flash, saves its byte 9 whole, and reboots for byte 9 `0x01` and `0xFF` but not `0x00` or `0xFE`. A Reset request restores both, and reboots the same way. Reboot and the version request get their answers. The web server's forms do not take a TFTP server or file name. A POST of them to the Live Data page gets a connection reset. The module's MAC takes the whole request, both fields included, and only after that does the module send a reset on the POST's connection, matched by both addresses and ports in both directions of the wire. The router passes it on sooner than its own timeout could have ended the connection. See [What the 4.6.2 image does with ASIX requests](ObserverIP-UDP-Reference.md#what-the-462-image-does-with-asix-requests). |
| `asix_cli` | The workspace's `observerip` CLI against an `observerip-sim run` on `198.18.0.0/24`, both as real processes. `discover --broadcast 127.0.0.1`, through a broadcast forward to UDP 25122 on loopback, prints `00:0E:C6:00:00:01`, `198.18.0.100` and an empty name. A second forward, to UDP 25124, only observes: a datagram the CLI sent there would reach the module and the capture. In its `--capture`, the CLI's three Searches are each exactly `ASIXXISA\0`, nothing else reaches the module's ASIX ports, and the module sends three replies. `update` runs only in the Linux namespace, with `--capture`, and reads frames from the module by their source MAC address. On the wire, the CLI's request is `tests/fixtures/upgrade-request-4.6.2.bin` with the host `198.18.0.1` and the firmware's file name, 164 bytes of type `0x05`. The image answers with the same bytes as type `0x06`, to port 25125. It reboots by software and comes back up. The test then sends Searches of its own until the capture holds a reply 10 s of simulated time after the first. The CLI is still waiting for a read request. Both tests then stop the simulator with Ctrl-C, require a clean exit without a capture failure, and read the finished capture whole: a record cut short fails them. The update test's capture holds that last reply, and from the module's boot until the simulator exited, the module sent nothing to a TFTP port, because the built-in shim has no loader. |
| `livedata` | A cold boot with `--forward 127.0.0.1:0:80` and `--mac` takes the DHCP lease under that address and serves the whole of `/livedata.htm`, ending in `</html>`, with the `CurrTime` field. `img/1.jpg`, `axcss0.css` and `axjs0.js` match the image's own bytes, and ten 1200-byte requests are each served whole. An in-process run stores frames that the image ignores until a 1200-byte request cannot fit before the end of the receive ring. With `skip`, the TOE writes a skip record and the page is served whole. With `fault`, the run stops at that request. Two more in-process runs filter the TCP segments the router sends the image, so each shows one trigger of the stop after a watchdog reset (see [Open questions](#open-questions)). In the first, the reset comes while three clients keep requesting the page. After it, only segments of connections the image has not seen reach it. The image reboots once. Right after the reboot, before the run goes on, the test opens one more connection, so the router always has a connection the image has not seen to forward while the image waits for DHCP. The rebooted image takes only those connections' SYNs and stops at a TCP transmit record of length 0 before its DHCP request completes. No page is served from a connection accepted after the reset. In the second, the test holds the router's FIN on a page's connection back from the image, then resets it while that FIN awaits acknowledgment. Only the FIN's retransmissions reach the rebooted image, and the run stops the same way. A synthetic program, which needs no image, checks that the in-process harness keeps the console output and the reset of a step that faults between LAN polls. |
| `livedata_tcp` | In-process boots read `/livedata.htm` through a forward, on the simulated clock. On the page's connection, every data segment is a flight's first half without PSH or, sent after it, its second half with PSH. No two first halves end at the same sequence number, no first half is sent twice, and each segment's first sending starts where the one before it ended. The image sends a second half again, with the same bytes, once for each acknowledgment the module's MAC accepted that covers only the first half. Each acknowledgment comes no earlier than the first half and strictly before the repeat. Made-up traces that break each of these rules fail the same check. With the router's default timer, that happens in three flights, each with a 1,456-byte first half. With the timer off, it happens 23–27 times. A first Live Data page after a boot stalls because the module's frames on its connection are lost from 0.2 s on. The client closes it after 3 s or resets it after 10 s, while the `HTTP TIMEOUT` countdown at xDATA `0x3b16` still runs. The router passes on a FIN or a reset that the module accepts, and within 100 ms the countdown reads −1. A later Live Data connection starts after the countdown would have reached 0. While its client keeps its side open for 100 ms after the page, the router sends the module no FIN on it. Once the client closes, the module accepts the router's FIN. The image then reaches its countdown check at `0x00f371` for that connection, found by the peer port that the new-connection callback at `0x04336b` stores in its record, and the module doesn't reboot. A client that closes or resets after 20 s, with the countdown at 0, gets the same FIN or reset to the module, which prints `HTTP TIMEOUT` and reboots within 1 s. |

The lockstep tests need `ucsim_51` from SDCC. The [µCsim probe](ObserverIP-uCsim-POC.md) reports 169,358 instructions because µCsim counts the breakpoint hit as an instruction.

Comparing against µCsim exposed these µCsim quirks:
- `pc` takes 16 bits, and instruction fetch wraps at 64 KB.
- `-C` runs commands before the HEX load.
- Commands piped on standard input are echoed out of order, so the tests run a script with `exec`.
- It keeps a value written to PSW.P until ACC changes.

## Open questions

- **System clock.** The SYSCK_SEL setting of the ObserverIP board needs confirming. The image adapts to all three settings and doesn't report CSREPR.SCS, and page timing doesn't reveal it. Reading CSREPR.SCS on a running module, or the board's strap pins, would settle it. See [Board facts](#board-facts).
- **PUSH and POP in FLAT mode.** The datasheet lists PUSH, POP and RET among the instructions that differ in FLAT mode without saying how. The core treats PUSH and POP as in LARGE mode, which matches µCsim and the image's startup; the ASIX CPU instruction guide, which is not public, would settle it.
- **MAC address source.** Whether a real module's configuration EEPROM or its vendor boot loader loads MACAR, and from where. See [the MAC address](#the-mac-address). The image uses an EEPROM at the configuration EEPROM's address but never touches its Node ID, so the address must already be in MACAR when the image starts. The `I2C_BOOT_DIS` strap, a dump of the EEPROM's first `0x30` bytes, or the boot loader would settle it.
- **Receive ring end.** The tested runs on a real module argue against dropping or halting, and the simulator writes a skip record. A TOE that stores the packet across the ring's end looks the same to the image; see [The receive ring end](#the-receive-ring-end).
- **Watchdog recovery.** The simulator now recovers by clearing EWT in the shim and delaying SW_RBT by one instruction; see [Watchdog recovery](#watchdog-recovery). Whether the vendor boot loader clears EWT itself, and how soon SW_RBT takes effect on hardware, are unknown. A dump of the boot region would answer the first.
- **Transmit records of length 0.** After a reboot, the image answers TCP that arrives before its DHCP lease with a record of length 0 (enqueue at `0x0394E4`, called from `0x02B65D` with the length at xDATA `0x3E59`), and sets TL4CMR.SP. The datasheet doesn't say whether the TOE sends nothing, sends a runt, or stops. The simulator stops the run (`TPBR packet record shorter than an Ethernet header`), so it doesn't yet show recovery from such a reboot. Two things trigger it. Under load, the router forwards new connections while the image waits for DHCP. Without load, a router FIN that the module has not acknowledged at the reset is enough: the router retransmits it with a backoff of at least 1 s that doubles each time, and one retransmission reaching the rebooted image before its lease is enough. In the test's run they came about 1 s and 3 s after the first FIN, and the image waits about 6.7 s for its lease. Until then it doesn't answer ARP either, so ARP probes don't trigger it. A reset after the router has freed the connection reboots normally. Making a real module reboot while a host keeps connecting would show whether it recovers, but not what its TOE does.
