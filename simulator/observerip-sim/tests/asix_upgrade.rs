//! What the stock 4.6.2 image does with the Upgrade request that IP Tools and
//! the `observerip` CLI send, with damaged copies of it, and with the other
//! ASIX request types. Each test that changes the module boots its own; the
//! requests the image must ignore share one. They require OBSERVERIP_FIRMWARE
//! naming the vendor image.
//!
//! The Upgrade handler reads the request where the network stack received it,
//! so a request shorter than a field it reads takes the rest from whatever
//! follows it there. The checks read that memory rather than assume it is clear.

use std::collections::BTreeSet;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::ops::Range;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use observerip_sim::board::Reset;
use observerip_sim::boot::CONFIG_SECTOR;
use observerip_sim::config::{self, BLOCK_LEN, RAM_COPY};
use observerip_sim::net::{CONNECTION_TIMEOUT, DEFAULT_LEASE, Event};
use observerip_sim::periph::mac::Delivery;
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, IpProtocol, Ipv4Packet, TcpPacket,
};

#[path = "support/station.rs"]
mod station;
use station::{Datagram, MODULE_MAC, READY, Station};
#[path = "support/stock.rs"]
mod stock;

/// The port the image takes requests for one module on.
const REQUEST_PORT: u16 = 25_124;
/// The port it takes Searches on, and requests the length of a Search reply.
const SEARCH_PORT: u16 = 25_122;
/// The port IP Tools and the CLI send an Upgrade request from.
const REPLY_PORT: u16 = 25_125;

/// The CLI's Upgrade request for the simulated module, shared with the CLI's
/// tests: host 192.168.0.1, the default lease's router, and the 4.6.2 file name.
const UPGRADE: &[u8] = include_bytes!("../../../tests/fixtures/upgrade-request-4.6.2.bin");
/// The image's Search reply for the simulated module, which is also the layout
/// of a Set request.
const SEARCH_REPLY: &[u8] = include_bytes!("../../../tests/fixtures/search-reply-4.6.2.bin");
const FILE_NAME: &[u8] = b"WH26x2_v4.6.2_0xB064B0E2.bin";

const SIGNATURE: Range<usize> = 0x00..0x08;
const MESSAGE_TYPE: usize = 0x08;
/// After a Set or Reset request the image reboots when bit 0 of this byte is
/// set, whatever the other bits: both handlers keep only bit 0 (`ANL A,#0x01`
/// at `0x0463DA` for Set and `0x0497D5` for Reset) and reboot when it is 1
/// (`CJNE A,#0x01` at `0x046476` and `0x04984D`, then `LCALL 0x04C951`). Set
/// also saves the whole byte; see [`SAVED_FLAGS`].
const FLAGS: usize = 0x09;
const NAME: Range<usize> = 0x0A..0x1A;
const MAC: Range<usize> = 0x1A..0x20;
const HOST: Range<usize> = 0x20..0x24;
const FILE_NAME_OFFSET: usize = 0x24;

const SET: u8 = 0x02;
const UPGRADE_TYPE: u8 = 0x05;
const RESET: u8 = 0x08;
const REBOOT: u8 = 0x0B;
const VERSION: u8 = 0x10;

/// The xDATA word in which the port-25124 dispatcher keeps the address of the
/// request it is handling.
const REQUEST_POINTER: usize = 0x41D3;
/// The longest request the image takes.
const LONGEST_REQUEST: usize = 193;
/// Internal RAM the image marks with `asix` before it reboots for an Upgrade.
const LOADER_MARKER: Range<usize> = 0x31..0x35;
/// The most file name bytes the image keeps.
const KEPT_FILE_NAME: usize = 63;
/// The configuration fields an Upgrade request may change.
const SAVED_BY_UPGRADE: [Range<usize>; 6] = [
    config::CHECKSUM,
    config::IP_ADDRESS,
    config::SUBNET_MASK,
    config::GATEWAY,
    config::TFTP_SERVER,
    config::FILE_NAME,
];
const INVALID_CONFIGURATION: &str = "Invalid configuration data!";

/// The pages with a form, which posts back to its own page.
const FORM_PAGES: [&str; 5] = [
    "/bscsetting.htm",
    "/weather.htm",
    "/station.htm",
    "/correction.htm",
    LIVE_DATA_PAGE,
];
const LIVE_DATA_PAGE: &str = "/livedata.htm";
/// The shared script `axjs0.js` in the image file; see
/// `docs/ObserverIP-HTTP-Server-v4.6.2.md`.
const SHARED_SCRIPT: Range<usize> = 0x05_7DC9..0x05_7DC9 + 7_136;
/// How long a host HTTP client waits for the module.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
/// A form body that names a TFTP server and a file, as the shared script's
/// "firmware update mission" check looks for.
const POSTED_FIELDS: &str = "tftps_ip=10.9.8.7&file_name=posted.bin";

/// How long the image may take to answer a request, and to reboot after it.
const ANSWER_LIMIT: Duration = Duration::from_millis(300);
/// How long the identifier sweep waits on each request. The image answers in
/// under 20 ms; anything later still fails the sweep, on a later request.
const SWEEP_WAIT: Duration = Duration::from_millis(40);

/// What the module did with one request.
struct Outcome {
    /// Every datagram it sent to the requester's port, whatever it carries.
    replies: Vec<Datagram>,
    /// Every ASIX management datagram it sent, to any address and port.
    management: Vec<Datagram>,
    reset: Option<Reset>,
    /// Internal RAM at [`LOADER_MARKER`], at the reset or at the end.
    marker: Vec<u8>,
    flash_written: bool,
    /// The working configuration block before the request, and at the reset
    /// or the end.
    ram_before: Vec<u8>,
    ram_after: Vec<u8>,
    /// The request as the handlers read it, with what followed it in memory,
    /// for a request to [`REQUEST_PORT`].
    seen: Vec<u8>,
    /// Where the console stood when the request arrived.
    console_mark: usize,
}

impl Outcome {
    fn assert_ignored(&self, case: &str) {
        assert!(self.replies.is_empty(), "{case}: {:?}", self.replies);
        assert!(self.management.is_empty(), "{case}: {:?}", self.management);
        assert_eq!(self.reset, None, "{case}");
        assert!(!self.flash_written, "{case}");
        assert_ne!(self.marker, b"asix", "{case}");
        assert_eq!(self.ram_before, self.ram_after, "{case}");
    }
}

fn working_block(station: &Station) -> Vec<u8> {
    let start = usize::from(RAM_COPY);
    station.runner.board().xram()[start..start + BLOCK_LEN].to_vec()
}

/// What the module sent since `since`, sorted two ways from one collection:
/// every datagram to the requester's port, [`REPLY_PORT`], whatever it
/// carries, and every ASIX management datagram, identified by its signature,
/// whatever its address and port.
fn sent_since(station: &Station, since: Duration) -> (Vec<Datagram>, Vec<Datagram>) {
    let datagrams = station.datagrams_since(since);
    let replies = datagrams
        .iter()
        .filter(|datagram| datagram.destination.port() == REPLY_PORT)
        .cloned()
        .collect();
    let management = datagrams
        .into_iter()
        .filter(|datagram| datagram.payload.starts_with(&UPGRADE[SIGNATURE]))
        .collect();
    (replies, management)
}

/// The file name saved in `block`, which the image always ends with a NUL.
fn saved_file_name(block: &[u8]) -> &[u8] {
    config::file_name(block).expect("a NUL-terminated file name")
}

fn saved_block(station: &Station) -> &[u8] {
    let start = usize::try_from(CONFIG_SECTOR.start).expect("small");
    &station.runner.board().flash()[start..start + BLOCK_LEN]
}

/// Sends `request` from the router's [`REPLY_PORT`] to `port` on the module,
/// to its address or as a broadcast, and runs for `wait` or until it resets.
fn send(
    station: &mut Station,
    port: u16,
    request: &[u8],
    broadcast: bool,
    wait: Duration,
) -> Outcome {
    let (ethernet, ip) = if broadcast {
        (EthernetAddress::BROADCAST, Ipv4Addr::BROADCAST)
    } else {
        (EthernetAddress(MODULE_MAC), station.address())
    };
    station.runner.board_mut().take_flash_modified();
    let ram_before = working_block(station);
    let resets = station.resets.len();
    let since = station.now();
    let console_mark = station.console.len();
    let frame = Datagram::frame(
        ethernet,
        SocketAddrV4::new(DEFAULT_LEASE.router, REPLY_PORT),
        SocketAddrV4::new(ip, port),
        request,
    );
    assert_eq!(station.inject(&frame), Delivery::Accepted);
    let end = since + wait;
    while station.now() < end && station.resets.len() == resets {
        station.step();
    }
    let xram = station.runner.board().xram();
    let pointer = usize::from(u16::from_be_bytes([
        xram[REQUEST_POINTER],
        xram[REQUEST_POINTER + 1],
    ]));
    let (replies, management) = sent_since(station, since);
    Outcome {
        seen: xram[pointer..pointer + LONGEST_REQUEST].to_vec(),
        replies,
        management,
        reset: station.resets.get(resets).map(|&(_, reset)| reset),
        marker: station.runner.cpu().iram()[LOADER_MARKER].to_vec(),
        flash_written: station.runner.board_mut().take_flash_modified(),
        ram_before,
        ram_after: working_block(station),
        console_mark,
    }
}

/// Boots a module and sends it `request` on [`REQUEST_PORT`].
fn boot_and_send(request: &[u8], broadcast: bool) -> (Station, Outcome) {
    let (_, image) = stock::firmware();
    let mut station = Station::boot(&image, MODULE_MAC);
    let outcome = send(&mut station, REQUEST_PORT, request, broadcast, ANSWER_LIMIT);
    (station, outcome)
}

/// Checks that the module answered with one datagram from `port` on its own
/// address to the requester, the router's [`REPLY_PORT`], and sent nothing
/// else to that port or with the ASIX signature. Returns the answer.
fn assert_answer<'a>(station: &Station, outcome: &'a Outcome, port: u16) -> &'a [u8] {
    assert_eq!(outcome.replies.len(), 1, "{:?}", outcome.replies);
    assert_eq!(
        outcome.management, outcome.replies,
        "the answer is the only ASIX datagram"
    );
    let reply = &outcome.replies[0];
    assert_eq!(reply.source, SocketAddrV4::new(station.address(), port));
    assert_eq!(
        reply.destination,
        SocketAddrV4::new(DEFAULT_LEASE.router, REPLY_PORT)
    );
    &reply.payload
}

/// Checks that the image took `request` as an Upgrade: it answered from `port`
/// with the request's own bytes as type 6, saved the server and file name it
/// read and its own addresses, changed nothing else, marked internal RAM for
/// the boot loader, and rebooted. Returns the saved block.
fn assert_upgraded<'a>(
    station: &'a Station,
    outcome: &Outcome,
    request: &[u8],
    port: u16,
) -> &'a [u8] {
    // The handler turns the request into its answer where it lies.
    let mut answer = request.to_vec();
    answer[MESSAGE_TYPE] = UPGRADE_TYPE + 1;
    assert_eq!(
        outcome.seen[..request.len()],
        answer,
        "the dispatcher's request pointer"
    );
    assert_eq!(
        assert_answer(station, outcome, port),
        answer,
        "the request, as type 6"
    );
    assert_eq!(outcome.reset, Some(Reset::Reboot), "{}", station.report());
    assert_eq!(outcome.marker, b"asix");

    assert!(outcome.flash_written);
    let block = saved_block(station);
    assert!(config::block_is_valid(block), "{block:02x?}");
    assert_eq!(
        block[config::LENGTH.start..],
        outcome.ram_after[config::LENGTH.start..],
        "flash holds the working copy"
    );
    for offset in 0..BLOCK_LEN {
        if outcome.ram_before[offset] != outcome.ram_after[offset] {
            assert!(
                SAVED_BY_UPGRADE.iter().any(|field| field.contains(&offset)),
                "the Upgrade changed configuration byte {offset:#05x}"
            );
        }
    }
    assert_eq!(block[config::IP_ADDRESS], DEFAULT_LEASE.address.octets());
    assert_eq!(
        block[config::SUBNET_MASK],
        DEFAULT_LEASE.subnet_mask.octets()
    );
    assert_eq!(block[config::GATEWAY], DEFAULT_LEASE.router.octets());
    assert_eq!(block[config::TFTP_SERVER], outcome.seen[HOST]);
    let read = &outcome.seen[FILE_NAME_OFFSET..];
    let kept = read
        .iter()
        .take(KEPT_FILE_NAME)
        .take_while(|&&byte| byte != 0)
        .count();
    assert_eq!(saved_file_name(block), &read[..kept]);
    block
}

fn with_type(request: &[u8], message_type: u8) -> Vec<u8> {
    let mut request = request.to_vec();
    request[MESSAGE_TYPE] = message_type;
    request
}

fn with_file_name(name: &[u8]) -> Vec<u8> {
    let mut request = UPGRADE.to_vec();
    request[FILE_NAME_OFFSET..].fill(0);
    request[FILE_NAME_OFFSET..FILE_NAME_OFFSET + name.len()].copy_from_slice(name);
    request
}

/// Runs until the image is up again after a reset at `mark`.
fn run_to_ready(station: &mut Station, mark: usize) {
    station.run_until("reboot to services", Station::BOOT_LIMIT, |station| {
        station.console[mark..].contains(READY)
    });
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn an_upgrade_request_saves_the_server_and_file_name_and_reboots() {
    let (mut station, outcome) = boot_and_send(UPGRADE, false);
    assert!(
        station.console[..outcome.console_mark].contains(INVALID_CONFIGURATION),
        "the first boot finds blank configuration flash"
    );
    let block = assert_upgraded(&station, &outcome, UPGRADE, REQUEST_PORT);
    assert_eq!(block[config::TFTP_SERVER], [192, 168, 0, 1]);
    assert_eq!(saved_file_name(block), FILE_NAME);
    let saved = block.to_vec();

    // The built-in shim has no TFTP client, so the image comes back up and
    // accepts the block it saved. Clearing the working copy as the reboot
    // starts shows that the image reads it back from flash.
    let start = usize::from(RAM_COPY);
    station.runner.board_mut().xram_mut()[start..start + BLOCK_LEN].fill(0);
    run_to_ready(&mut station, outcome.console_mark);
    assert!(
        !station.console[outcome.console_mark..].contains(INVALID_CONFIGURATION),
        "{}",
        station.report()
    );
    assert_eq!(
        working_block(&station),
        saved,
        "the block read back from flash"
    );
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn the_image_does_not_read_the_name_in_an_upgrade_request() {
    let mut request = UPGRADE.to_vec();
    request[NAME].copy_from_slice(b"not this module!");
    let (station, outcome) = boot_and_send(&request, false);
    assert_upgraded(&station, &outcome, &request, REQUEST_PORT);
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn a_broadcast_upgrade_request_is_taken_by_the_module_it_names() {
    let (station, outcome) = boot_and_send(UPGRADE, true);
    assert_upgraded(&station, &outcome, UPGRADE, REQUEST_PORT);
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn the_image_keeps_63_bytes_of_a_127_byte_file_name() {
    let request = with_file_name(&[b'a'; 127]);
    let (station, outcome) = boot_and_send(&request, false);
    let block = assert_upgraded(&station, &outcome, &request, REQUEST_PORT);
    assert_eq!(saved_file_name(block), [b'a'; 63]);
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn the_image_keeps_63_bytes_of_a_file_name_without_a_terminator() {
    let mut request = UPGRADE.to_vec();
    request[FILE_NAME_OFFSET..].fill(b'b');
    let (station, outcome) = boot_and_send(&request, false);
    let block = assert_upgraded(&station, &outcome, &request, REQUEST_PORT);
    assert_eq!(saved_file_name(block), [b'b'; 63]);
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn the_image_saves_file_name_bytes_outside_ascii_as_sent() {
    let name = b"fw-\xC3\xA9\xE2\x98\x83-\xFF\x01.bin";
    let request = with_file_name(name);
    let (station, outcome) = boot_and_send(&request, false);
    let block = assert_upgraded(&station, &outcome, &request, REQUEST_PORT);
    assert_eq!(saved_file_name(block), name);
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn an_upgrade_request_one_byte_short_is_taken() {
    let request = &UPGRADE[..UPGRADE.len() - 1];
    let (station, outcome) = boot_and_send(request, false);
    let block = assert_upgraded(&station, &outcome, request, REQUEST_PORT);
    assert_eq!(saved_file_name(block), FILE_NAME);
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn an_upgrade_request_without_a_file_name_reads_one_past_its_end() {
    let request = &UPGRADE[..FILE_NAME_OFFSET];
    let (station, outcome) = boot_and_send(request, false);
    assert_upgraded(&station, &outcome, request, REQUEST_PORT);
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn an_upgrade_request_that_ends_inside_the_host_address_is_taken() {
    // 33 bytes, one into the host address, is the shortest request the image
    // acts on. It ignores 32, which still hold the whole MAC address.
    let request = &UPGRADE[..HOST.start + 1];
    let (station, outcome) = boot_and_send(request, false);
    assert_upgraded(&station, &outcome, request, REQUEST_PORT);
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn the_image_ignores_upgrade_requests_it_cannot_check() {
    let (_, image) = stock::firmware();
    let mut station = Station::boot(&image, MODULE_MAC);
    let mut other_mac = UPGRADE.to_vec();
    other_mac[MAC.end - 1] ^= 0x01;
    let mut other_signature = UPGRADE.to_vec();
    other_signature[SIGNATURE.end - 1] = b'B';
    let mut too_long = UPGRADE.to_vec();
    too_long.resize(LONGEST_REQUEST + 1, 0);
    let cases: [(&str, &[u8], u16, bool); 7] = [
        ("for another MAC address", &other_mac, REQUEST_PORT, false),
        (
            "for another MAC address, broadcast",
            &other_mac,
            REQUEST_PORT,
            true,
        ),
        (
            "with another signature",
            &other_signature,
            REQUEST_PORT,
            false,
        ),
        ("of 32 bytes", &UPGRADE[..HOST.start], REQUEST_PORT, false),
        (
            "of 9 bytes",
            &UPGRADE[..MESSAGE_TYPE + 1],
            REQUEST_PORT,
            false,
        ),
        ("of 194 bytes", &too_long, REQUEST_PORT, false),
        ("to the Search port", UPGRADE, SEARCH_PORT, false),
    ];
    for (case, request, port, broadcast) in cases {
        let outcome = send(&mut station, port, request, broadcast, ANSWER_LIMIT);
        outcome.assert_ignored(&format!("an Upgrade request {case}"));
        assert!(!station.console[outcome.console_mark..].contains("gudpbc_Handle"));
    }
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn the_image_ignores_every_other_request_type() {
    let (_, image) = stock::firmware();
    let mut station = Station::boot(&image, MODULE_MAC);
    // Each port's template leaves out the types with a handler there, but for
    // two on UDP 25124: Set, which takes only 193 bytes, and 0x12, which
    // changes nothing here. Not every type left out has a test on that port:
    // Search on UDP 25124, and Set, Reset and Reboot on UDP 25122, have none.
    let sweeps: [(u16, &[u8], &[u8]); 2] = [
        (
            REQUEST_PORT,
            UPGRADE,
            &[0x00, UPGRADE_TYPE, RESET, REBOOT, VERSION],
        ),
        (
            SEARCH_PORT,
            SEARCH_REPLY,
            &[0x00, SET, UPGRADE_TYPE, RESET, REBOOT],
        ),
    ];
    // UART output arrives in pieces, so a line can straddle two requests'
    // windows: search the whole sweep and its tail from one offset too.
    let sweep_console = station.console.len();
    for (port, base, handled) in sweeps {
        for message_type in (0..=u8::MAX).filter(|id| !handled.contains(id)) {
            let request = with_type(base, message_type);
            let outcome = send(&mut station, port, &request, false, SWEEP_WAIT);
            let case = format!("type {message_type:#04x} to port {port}");
            outcome.assert_ignored(&case);
            assert!(
                !station.console[outcome.console_mark..].contains("gudpbc_Handle"),
                "{case}"
            );
        }
    }
    // Nothing comes late either.
    station.runner.board_mut().take_flash_modified();
    let resets = station.resets.len();
    let since = station.now();
    station.run_for(ANSWER_LIMIT);
    assert_eq!(station.resets.len(), resets);
    assert!(!station.runner.board_mut().take_flash_modified());
    let (replies, management) = sent_since(&station, since);
    assert!(replies.is_empty(), "{replies:?}");
    assert!(management.is_empty(), "{management:?}");
    assert!(
        !station.console[sweep_console..].contains("gudpbc_Handle"),
        "the sweep or its tail"
    );
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn a_version_request_names_the_firmware_version() {
    let request = with_type(&UPGRADE[..=MESSAGE_TYPE], VERSION);
    let (station, outcome) = boot_and_send(&request, false);
    let mut answer = b"ASIXXISA\x11\x004.6.2".to_vec();
    answer.resize(30, 0);
    assert_eq!(assert_answer(&station, &outcome, REQUEST_PORT), answer);
    assert_eq!(outcome.reset, None);
    assert!(!outcome.flash_written);
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn a_reboot_request_is_answered_then_reboots_without_the_loader_marker() {
    let request = with_type(UPGRADE, REBOOT);
    let (station, outcome) = boot_and_send(&request, false);
    assert_eq!(
        assert_answer(&station, &outcome, REQUEST_PORT),
        with_type(&request, REBOOT + 1)
    );
    assert_eq!(outcome.reset, Some(Reset::Reboot));
    assert_ne!(outcome.marker, b"asix");
    assert!(!outcome.flash_written);
}

/// Where a Set request carries the TFTP server and the file name, as the
/// Search reply does. Set's parser at `0x0383D9` copies 4 bytes from 0x7b to
/// the configuration block's TFTP server (`0x038620`) and 64 bytes from 0x7f
/// to its file name (`0x038654`).
const SET_TFTP_SERVER: Range<usize> = 0x7B..0x7F;
const SET_FILE_NAME: Range<usize> = 0x7F..0xBF;
/// The settings the Set tests change: a TFTP server in TEST-NET-1 (RFC 5737)
/// and a file name, neither of which the image acts on without a loader.
const NEW_TFTP_SERVER: [u8; 4] = [192, 0, 2, 9];
const NEW_FILE_NAME: &[u8] = b"set-test.bin";
/// The configuration byte in which Set saves the whole of request byte 9
/// ([`FLAGS`]): the parser copies it to xDATA `0x3047` (`0x0383FE`), and the
/// reply builder at `0x031606` puts it back at byte 9 (`0x03163E`).
const SAVED_FLAGS: usize = 0x88;
/// Byte 9 for a Set or Reset request with bit 0 clear: with none of the other
/// bits, and with all of them. Only bit 0 decides the reboot, so the other bits
/// may neither cause one nor be needed for one.
const BIT_0_CLEAR: [u8; 2] = [0x00, 0xFE];
/// With bit 0 set: alone, and with every other bit.
const BIT_0_SET: [u8; 2] = [0x01, 0xFF];

/// The module's own settings as a Set request, with the TFTP server and file
/// name changed and byte 9 set to `flags`.
fn set_request(flags: u8) -> Vec<u8> {
    let mut request = with_type(SEARCH_REPLY, SET);
    request[FLAGS] = flags;
    request[SET_TFTP_SERVER].copy_from_slice(&NEW_TFTP_SERVER);
    request[SET_FILE_NAME].fill(0);
    request[SET_FILE_NAME][..NEW_FILE_NAME.len()].copy_from_slice(NEW_FILE_NAME);
    request
}

/// Checks that a Set reply, and the block in RAM and in flash, carry the new
/// TFTP server and file name, and the whole of byte 9 as sent, `flags`.
fn assert_settings_set(station: &Station, outcome: &Outcome, flags: u8) {
    let case = format!("byte 9 {flags:#04x}");
    let reply = assert_answer(station, outcome, REQUEST_PORT);
    assert_eq!(reply.len(), LONGEST_REQUEST, "{case}");
    assert_eq!(reply[MESSAGE_TYPE], SET + 1, "{case}");
    assert_eq!(reply[FLAGS], flags, "{case}: the reply's byte 9");
    assert_eq!(reply[MAC], MODULE_MAC, "{case}");
    assert_eq!(
        reply[SET_TFTP_SERVER], NEW_TFTP_SERVER,
        "{case}: the reply's server"
    );
    let terminated = [NEW_FILE_NAME, b"\0"].concat();
    assert_eq!(
        reply[SET_FILE_NAME][..terminated.len()],
        terminated,
        "{case}: the reply's file name"
    );
    assert!(outcome.flash_written, "{case}");
    let block = saved_block(station);
    assert!(config::block_is_valid(block), "{case}");
    for (copy, block) in [("flash", block), ("RAM", &outcome.ram_after[..])] {
        assert_eq!(
            block[config::TFTP_SERVER],
            NEW_TFTP_SERVER,
            "{case}: {copy}"
        );
        assert_eq!(
            config::file_name(block),
            Some(NEW_FILE_NAME),
            "{case}: {copy}"
        );
        assert_eq!(block[SAVED_FLAGS], flags, "{case}: {copy}: byte 9, whole");
    }
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn a_set_request_saves_its_settings_without_rebooting_when_bit_0_is_clear() {
    for flags in BIT_0_CLEAR {
        let (station, outcome) = boot_and_send(&set_request(flags), false);
        assert_settings_set(&station, &outcome, flags);
        assert_eq!(outcome.reset, None, "byte 9 {flags:#04x}: bit 0 is clear");
    }
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn a_set_request_saves_its_settings_and_reboots_when_bit_0_is_set() {
    for flags in BIT_0_SET {
        let (station, outcome) = boot_and_send(&set_request(flags), false);
        assert_settings_set(&station, &outcome, flags);
        assert_eq!(
            outcome.reset,
            Some(Reset::Reboot),
            "byte 9 {flags:#04x}: bit 0 is set"
        );
        assert_ne!(outcome.marker, b"asix", "byte 9 {flags:#04x}");
    }
}

/// Boots a module, changes its saved TFTP server and file name with an
/// Upgrade request, and sends a Reset request with byte 9 set to `flags`.
fn upgrade_then_reset(flags: u8) -> (Station, Outcome) {
    let (mut station, upgrade) = boot_and_send(UPGRADE, false);
    assert_upgraded(&station, &upgrade, UPGRADE, REQUEST_PORT);
    run_to_ready(&mut station, upgrade.console_mark);
    // Flash still holds what the Upgrade saved, right up to the Reset.
    let block = saved_block(&station);
    assert_eq!(block[config::TFTP_SERVER], [192, 168, 0, 1]);
    assert_eq!(saved_file_name(block), FILE_NAME);

    let mut request = with_type(UPGRADE, RESET);
    request[FLAGS] = flags;
    let outcome = send(&mut station, REQUEST_PORT, &request, false, ANSWER_LIMIT);
    (station, outcome)
}

/// Checks that a Reset answered and restored the defaults to flash.
fn assert_defaults_restored(station: &Station, outcome: &Outcome, flags: u8) {
    let case = format!("byte 9 {flags:#04x}");
    let reply = assert_answer(station, outcome, REQUEST_PORT);
    assert_eq!(reply.len(), LONGEST_REQUEST, "{case}");
    assert_eq!(reply[MESSAGE_TYPE], RESET + 1, "{case}");
    assert!(outcome.flash_written, "{case}");
    let block = saved_block(station);
    assert!(config::block_is_valid(block), "{case}");
    assert_eq!(block[config::TFTP_SERVER], [192, 168, 0, 2], "{case}");
    assert_eq!(saved_file_name(block), b"wh2602USA_v4.6.bin", "{case}");
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn a_reset_request_restores_the_defaults_without_rebooting_when_bit_0_is_clear() {
    for flags in BIT_0_CLEAR {
        let (station, outcome) = upgrade_then_reset(flags);
        assert_defaults_restored(&station, &outcome, flags);
        assert_eq!(outcome.reset, None, "byte 9 {flags:#04x}: bit 0 is clear");
    }
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn a_reset_request_restores_the_defaults_and_reboots_when_asked() {
    for flags in BIT_0_SET {
        let (station, outcome) = upgrade_then_reset(flags);
        assert_defaults_restored(&station, &outcome, flags);
        assert_eq!(
            outcome.reset,
            Some(Reset::Reboot),
            "byte 9 {flags:#04x}: bit 0 is set"
        );
        assert_ne!(outcome.marker, b"asix", "byte 9 {flags:#04x}");
    }
}

/// A TCP segment on the module's wire.
#[derive(Debug)]
struct Segment {
    at: Duration,
    source: SocketAddrV4,
    destination: SocketAddrV4,
    seq: u32,
    syn: bool,
    ack: bool,
    rst: bool,
    payload: Vec<u8>,
}

/// The IPv4 TCP segments in `frames`, each with its time.
fn segments<'a>(frames: impl IntoIterator<Item = (Duration, &'a [u8])>) -> Vec<Segment> {
    frames
        .into_iter()
        .filter_map(|(at, frame)| {
            let ethernet = EthernetFrame::new_checked(frame).ok()?;
            (ethernet.ethertype() == EthernetProtocol::Ipv4).then_some(())?;
            let ip = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
            (ip.next_header() == IpProtocol::Tcp).then_some(())?;
            let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
            Some(Segment {
                at,
                source: SocketAddrV4::new(ip.src_addr(), tcp.src_port()),
                destination: SocketAddrV4::new(ip.dst_addr(), tcp.dst_port()),
                seq: tcp.seq_number().0.cast_unsigned(),
                syn: tcp.syn(),
                ack: tcp.ack(),
                rst: tcp.rst(),
                payload: tcp.payload().to_vec(),
            })
        })
        .collect()
}

/// The bytes that `segments` carry in sequence order from `start`: each byte
/// once, however often it was sent, up to the first gap.
fn stream(segments: &[&Segment], start: u32) -> Vec<u8> {
    let mut pieces: Vec<(u32, &[u8])> = segments
        .iter()
        .map(|segment| (segment.seq.wrapping_sub(start), &segment.payload[..]))
        .filter(|(offset, _)| *offset < 1 << 31)
        .collect();
    pieces.sort_by_key(|(offset, _)| *offset);
    let mut bytes = Vec::new();
    for (offset, payload) in pieces {
        let Ok(offset) = usize::try_from(offset) else {
            break;
        };
        if offset > bytes.len() {
            break;
        }
        if let Some(new) = payload.get(bytes.len() - offset..) {
            bytes.extend_from_slice(new);
        }
    }
    bytes
}

/// How a POST went: it connected and sent its request, and then reading the
/// response gave this.
#[derive(Debug)]
struct Posted {
    /// The client's own address, by which the router reports the connection.
    local: SocketAddr,
    response: std::io::Result<Vec<u8>>,
}

/// The HTTP/1.0 request that posts `body` to `path`.
fn post_request(path: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.0\r\nContent-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// Posts `body` to `path` with HTTP/1.0 and reads to the close. Fails only if
/// connecting or sending fails; how the read ended is in the result.
fn post(address: SocketAddr, path: &str, body: &str) -> std::io::Result<Posted> {
    let mut stream = TcpStream::connect(address)?;
    let local = stream.local_addr()?;
    stream.set_read_timeout(Some(RESPONSE_TIMEOUT))?;
    stream.write_all(post_request(path, body).as_bytes())?;
    let mut response = Vec::new();
    let response = stream.read_to_end(&mut response).map(|_| response);
    Ok(Posted { local, response })
}

/// Where the station's records stood before one POST.
#[derive(Clone, Copy)]
struct Marks {
    sent: usize,
    received: usize,
    events: usize,
}

impl Marks {
    fn of(station: &Station) -> Self {
        Self {
            sent: station.sent.len(),
            received: station.received.len(),
            events: station.events.len(),
        }
    }
}

/// What the router sent the module at `web` on the one connection the module
/// accepted, from the router's SYN on up to the module's reset, whichever
/// segments carried it: `accepted` holds the segments the module took, and
/// `from_module` the ones it sent.
///
/// # Panics
///
/// If the module accepted other than one connection, the router opened it
/// with other than one SYN, or the module did not reset it.
fn request_before_reset(
    web: SocketAddrV4,
    accepted: &[Segment],
    from_module: &[Segment],
) -> Vec<u8> {
    // A SYN-ACK sent again is the same connection.
    let connections: Vec<SocketAddrV4> = from_module
        .iter()
        .filter(|segment| segment.source == web && segment.syn && segment.ack)
        .map(|segment| segment.destination)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let [router] = connections[..] else {
        panic!("the module accepted one connection: {from_module:?}");
    };
    // The request starts right after the router's SYN, however the router
    // split it into segments. A SYN sent again has the same number.
    let syns: Vec<u32> = accepted
        .iter()
        .filter(|segment| {
            segment.source == router && segment.destination == web && segment.syn && !segment.ack
        })
        .map(|segment| segment.seq)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let [syn] = syns[..] else {
        panic!("the router opened the connection with one SYN: {accepted:?}");
    };
    let Some(reset) = from_module
        .iter()
        .find(|segment| segment.source == web && segment.destination == router && segment.rst)
    else {
        panic!("the module reset the POST's connection: {from_module:?}");
    };
    let carried: Vec<&Segment> = accepted
        .iter()
        .filter(|segment| {
            segment.source == router && segment.destination == web && segment.at < reset.at
        })
        .collect();
    stream(&carried, syn.wrapping_add(1))
}

/// Checks that the module took the whole POST of `body` to `page` from the
/// host client at `client`, and then reset that connection itself, and that
/// the router passed the reset on to the client before its own timeout could
/// have ended the connection. The two directions of the wire are matched by
/// both addresses and ports, and the request is read from the router's SYN
/// on, whichever segments carry it. Only frames the module's MAC accepted
/// count as reaching the module, and a frame the module sent in the same poll
/// as one it accepted came first: the LAN takes the module's frames before it
/// offers the router's.
fn assert_module_reset(
    station: &Station,
    marks: Marks,
    client: SocketAddr,
    page: &str,
    body: &str,
) {
    let web = SocketAddrV4::new(station.address(), 80);
    let request = post_request(page, body);
    let accepted = segments(
        station.received[marks.received..]
            .iter()
            .filter(|received| received.delivery == Delivery::Accepted)
            .map(|received| (received.at, &received.frame[..])),
    );
    let from_module = segments(
        station.sent[marks.sent..]
            .iter()
            .map(|sent| (sent.at, &sent.frame[..])),
    );
    assert_eq!(
        String::from_utf8_lossy(&request_before_reset(web, &accepted, &from_module)),
        request,
        "the module took the whole request to {page}, with both fields, before its reset"
    );
    let resets: Vec<&Event> = station.events[marks.events..]
        .iter()
        .filter(|event| matches!(event, Event::Reset { peer, .. } if *peer == client))
        .collect();
    let [Event::Reset { lasted, reason, .. }] = resets[..] else {
        panic!(
            "the router reported one reset of {client}: {:?}",
            &station.events[marks.events..]
        );
    };
    // The router reports its own timeout with the same reason as a reset
    // from the module, so only the time tells them apart.
    assert!(
        reason.contains("module") && *lasted < CONNECTION_TIMEOUT,
        "the router reset {client} before its timeout could have: {:?}",
        resets[0]
    );
}

/// A POST split inside its request line is read whole from the router's
/// SYN on, a segment sent again counts once, and what reached the module
/// after its reset does not count. The segments are made up, so no firmware
/// is needed.
#[test]
fn a_post_split_inside_its_request_line_is_read_whole() {
    let web = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 100), 80);
    let router = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 1), 49_152);
    let request = post_request(LIVE_DATA_PAGE, POSTED_FIELDS);
    let (start, rest) = request.as_bytes().split_at(2);
    assert_eq!(start, b"PO", "split inside the method");
    let segment = |at: u64, source, destination, seq: u32, payload: &[u8]| Segment {
        at: Duration::from_millis(at),
        source,
        destination,
        seq,
        syn: false,
        ack: true,
        rst: false,
        payload: payload.to_vec(),
    };
    let end = 1_001 + u32::try_from(request.len()).expect("short");
    let accepted = [
        Segment {
            syn: true,
            ack: false,
            ..segment(1, router, web, 1_000, b"")
        },
        segment(3, router, web, 1_001, start),
        segment(4, router, web, 1_003, rest),
        segment(5, router, web, 1_001, start),
        segment(7, router, web, end, b"late"),
    ];
    let from_module = [
        Segment {
            syn: true,
            ..segment(2, web, router, 5_000, b"")
        },
        Segment {
            rst: true,
            ..segment(6, web, router, 5_001, b"")
        },
    ];
    assert!(
        !accepted
            .iter()
            .any(|segment| segment.payload.starts_with(b"POST ")),
        "no segment carries the method whole"
    );
    assert_eq!(
        String::from_utf8_lossy(&request_before_reset(web, &accepted, &from_module)),
        request
    );
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn the_web_server_takes_no_tftp_server_or_file_name() {
    let (_, image) = stock::firmware();
    // The shared script checks `tftps_ip` and `file_name` for a "firmware
    // update mission" form, but no page has those fields.
    let file = image.bytes();
    for field in [&b"tftps_ip"[..], b"file_name"] {
        let found: Vec<usize> = file
            .windows(field.len())
            .enumerate()
            .filter_map(|(offset, window)| (window == field).then_some(offset))
            .collect();
        assert!(!found.is_empty());
        assert!(
            found.iter().all(|offset| SHARED_SCRIPT.contains(offset)),
            "{found:x?}"
        );
    }

    // Nor does a form take them.
    let mut station = Station::boot(&image, MODULE_MAC);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    station.lan.forward(listener, 80).expect("forward");
    let (before, saved_before) = (working_block(&station), saved_block(&station).to_vec());
    for page in FORM_PAGES {
        let marks = Marks::of(&station);
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let _ = sender.send(post(address, page, POSTED_FIELDS));
        });
        let deadline = Instant::now() + RESPONSE_TIMEOUT;
        let response = loop {
            if let Ok(response) = receiver.try_recv() {
                break response;
            }
            assert!(Instant::now() < deadline, "{page} {}", station.report());
            station.step();
        };
        let posted =
            response.unwrap_or_else(|error| panic!("{page}: connecting or sending: {error}"));
        // The settings pages answer 200 OK; the test checks only the status
        // line, not which page answered. The image resets a POST of these
        // fields to the Live Data page instead: the read fails with a reset
        // that the module sent on the POST's connection and the router passed
        // on before its own timeout could.
        if page == LIVE_DATA_PAGE {
            let error = posted
                .response
                .expect_err("the module resets the connection");
            assert_eq!(error.kind(), ErrorKind::ConnectionReset, "{page}: {error}");
            assert_module_reset(&station, marks, posted.local, page, POSTED_FIELDS);
        } else {
            let response = posted
                .response
                .unwrap_or_else(|error| panic!("{page}: {error}"));
            assert!(response.starts_with(b"HTTP/1.0 200 OK\r\n"), "{page}");
        }
        for (copy, block, before) in [
            ("RAM", working_block(&station), &before),
            ("flash", saved_block(&station).to_vec(), &saved_before),
        ] {
            for field in [config::TFTP_SERVER, config::FILE_NAME] {
                assert_eq!(block[field.clone()], before[field], "{page}: {copy}");
            }
        }
    }
}
