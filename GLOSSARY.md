# ObserverIP firmware updates

This glossary describes delivering a firmware image to an original Ambient Weather ObserverIP and confirming the running version.

## Language

**ObserverIP module**

The original Ambient Weather Ethernet receiver that collects weather station readings. Its MAC address identifies it when requesting an update.

**Firmware image**

The file supplied for installation on an **ObserverIP module**.

**Selected-module update**

An update requested for a discovered **ObserverIP module** identified by its MAC address.

**Search reply**

The datagram in which an **ObserverIP module** answers a discovery search with its name, MAC address, IPv4 address and settings.
_Avoid_: Discovery response, announcement

**Upgrade request**

The datagram that asks one **ObserverIP module**, named by its MAC address, to restart and fetch a **Firmware image** from the computer it names. The module saves that computer's address and the file name in its **Configuration block** before it restarts.
_Avoid_: Update request, trigger

**Power-on recovery**

The vendor’s procedure for offering a **Firmware image** to a module at startup when its normal update path is unavailable.

**Read attempt**

A client asks for the **Firmware image**. The request may be lost before the updater accepts it. The client can receive every byte and send its last acknowledgment even if that acknowledgment never reaches the updater.

**Read session**

Delivery of the **Firmware image** starting when the updater accepts a TFTP read request.

**Requester**

The peer whose TFTP read request starts a **Read session**.

**Resend deadline**

The point in a **Read session** when the updater counts a timeout if the current block is still unacknowledged after it handles queued replies. An acknowledgment for a later block can prompt one early resend before this deadline without moving it.

**Dropped session**

A **Read session** the updater abandons after exhausting its wait for acknowledgments. A new read request can start another session.

**Peer abort**

A **Read session** ended by a TFTP error from the **Requester**. The updater stops serving the **Firmware image**, so the update must be started again.

**Transfer completion**

The point at which the updater accepts an acknowledgment of the final block of the **Firmware image** in a **Read session**. Checking the running firmware version on the selected **ObserverIP module** after restart verifies installation separately.

**Loopback test peer**

A stand-in for an **ObserverIP module** on the test machine that answers the updater with scripted packets in automated tests, by unicast or, inside an isolated network namespace, by broadcast as the module does. Unlike the **Simulator**, it runs no **Firmware image**.
_Avoid_: Simulator, fake module

**Impairment proxy**

A relay in automated tests between the updater and a TFTP requester that loses, duplicates, delays, and so reorders their datagrams, as a seeded generator decides. It can also hold back one chosen datagram so that it arrives out of order, or lose every acknowledgment of the final block and the first TFTP error, so that the requester cannot learn how the **Read session** ended. The updater knows: it dropped the session, and its error is what was lost. With no impairment it only records what crossed it.
_Avoid_: Lossy link, chaos proxy

## Simulation

**Simulator**

Software that runs an unmodified **Firmware image** the way an **ObserverIP module** would, with no module present.
_Avoid_: Emulator

**Boot**

For observations in the **Simulator**, the interval from power-on or a reset until the next reset. The runner counts resets to identify each boot, including resets a test injects between steps.

**Boot region**

The flash below the **Firmware image** that holds the module's boot loader. The vendor's **Firmware image** files do not include it.

**Boot shim**

The **Simulator**'s stand-in for the vendor boot loader in the **Boot region**. It provides only what the **Firmware image** needs from a loader.
_Avoid_: Fake loader, stub loader

**Configuration block**

The module's saved settings, such as its network, upload and account settings, which the **Firmware image** keeps in flash apart from itself.
_Avoid_: Config sector, EEPROM settings

**Restore**

Returning the **Configuration block** to the defaults in the **Firmware image**, from the web interface or by a request over the network.
_Avoid_: Factory reset, Reset

**Flash sector**

One of eleven regions of the AX11015's flash that can be erased independently. Sector SA1 holds the **Configuration block**, between the boot loader in SA0 and the **Firmware image** starting in SA2.

**Flash state**

A saved copy of a simulated module's whole flash, including its **Boot region**, **Configuration block** and **Firmware image**. The **Simulator** starts a fresh boot from these bytes on a later run.
_Avoid_: Snapshot, disk image

**Fault**

A stop the **Simulator** makes when the **Firmware image** uses hardware behavior that the **Simulator** does not model.
_Avoid_: Crash, error

**CPU core**

The 1T 80390 processor block inside the AX11015. It fetches and executes instructions from the **Firmware image** and accesses memory and peripheral registers.
_Avoid_: CPU

**Watchdog reset**

A reset of the **CPU core** triggered by a watchdog timeout while watchdog resets are enabled.

**Software reset**

A reset requested by the **Firmware image** that restarts the **CPU core** and resets system logic.

**Software reboot**

A reset requested by the **Firmware image** that restarts the **CPU core**, resets system logic, and reruns the boot loader's program mirroring.

**Watchdog recovery**

How the **Firmware image** responds to a **Watchdog reset**: it sees that the watchdog caused the reset and requests a **Software reboot**. Internal RAM, xDATA and flash keep their contents through both resets.

**Automatic Restart**

The **Software reboot** the **Firmware image** requests when its upload server has not responded for 20 minutes. The **Virtual LAN** reaches no upload server, so a **Simulator** run gets one 20 minutes after power-on.
_Avoid_: Auto reboot, server watchdog

**TCP/IP offload engine**

The AX11015 block between the Ethernet MAC and the **CPU core** that moves network packets through memory and checks and fills in their checksums.
_Avoid_: Network stack, NIC

**Receive ring**

The pages of memory where the **TCP/IP offload engine** stores received packets, in order, for the **Firmware image** to take. After the last page it starts again at the first.
_Avoid_: Receive buffer (the Ethernet MAC's own buffer)

**Skip record**

An empty entry that the **Simulator**'s **TCP/IP offload engine** writes at the end of the **Receive ring** when the next packet does not fit before the end, so that the packet starts on the first page.

**Transmit ring**

The pages of memory where the **Firmware image** queues packets for the **TCP/IP offload engine** to send. Each packet starts with a record giving its length and the page of the next one.
_Avoid_: Transmit buffer (the Ethernet MAC's own buffer)

**Virtual LAN**

The simulated Ethernet network that joins a **Simulator**'s module to programs on the host computer. Its only other member is the **Virtual router**, and it has no route to the internet.
_Avoid_: Virtual network, bridge, tap

**Virtual router**

The member of the **Virtual LAN** that gives the simulated module its **Lease** and relays **Port forward** connections and **UDP forward** datagrams to it. It uses a configurable delayed-acknowledgment timer for the data the module sends on a **Port forward** connection.
_Avoid_: Gateway, host stack

**Lease**

The address the **Virtual router** lends the simulated module over DHCP. It lasts 24 hours of simulated time unless the module renews it, and it is the only way the module gets an address the router forwards to.
_Avoid_: Static address

**Port forward**

A host address whose TCP connections the **Virtual router** relays to one port on the simulated module while the module holds its **Lease**.
_Avoid_: Tunnel, proxy

**UDP forward**

A specific host address and port whose datagrams the **Virtual router** relays to one UDP port on the simulated module, at its **Lease** or as a broadcast. The router gives each sender a port of its own for each forward it sends to. The module's answers from the forward's module port return to the sender from that forward. Answers from another module port return from a host socket the router opens for that exchange, never from another **UDP forward**, and what the sender sends back to that socket reaches the module from the same router port. So a sender's datagrams to each forward keep their own router port, whichever forward it sent to first.
_Avoid_: UDP proxy, NAT
