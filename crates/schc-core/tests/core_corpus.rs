use schc_core::packet::{
    CoapMessage, CoapOption, Ipv6UdpCoapPacket, Ipv6UdpPacket, PacketMetadata,
};
use schc_core::{
    Compressor, Decompressor, Direction, ExternalValueProvider, FieldRef, Position, RuleContext,
    SidRegistry,
};
use std::collections::BTreeSet;
use std::net::Ipv6Addr;
use std::sync::Arc;

fn fixture(name: &str) -> String {
    format!("{}/../../fixtures/core/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn load_context() -> RuleContext {
    let sid = SidRegistry::load_path(fixture("ietf-schc@2026-09-22.sid")).unwrap();
    let sor = std::fs::read(fixture("core.sor")).unwrap();
    RuleContext::from_cbor_slice(&sor, sid).unwrap()
}

fn address(iid: u16) -> Ipv6Addr {
    match iid {
        1 => "2001:db8::1".parse().unwrap(),
        2 => "2001:db8::2".parse().unwrap(),
        _ => unreachable!("core packet addresses use the device and application IIDs"),
    }
}

fn udp_packet(
    source_iid: u16,
    destination_iid: u16,
    source_port: u16,
    destination_port: u16,
    hop_limit: u8,
    payload: &[u8],
) -> Vec<u8> {
    Ipv6UdpPacket::new(
        PacketMetadata::new(
            address(source_iid),
            address(destination_iid),
            source_port,
            destination_port,
            0,
            0,
            hop_limit,
        ),
        payload,
    )
    .unwrap()
    .to_vec()
}

fn ipv6_packet(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    next_header: u8,
    hop_limit: u8,
    payload: &[u8],
) -> Vec<u8> {
    let payload_len = u16::try_from(payload.len()).unwrap();
    let mut packet = Vec::with_capacity(40 + payload.len());
    packet.extend_from_slice(&[0x60, 0, 0, 0]);
    packet.extend_from_slice(&payload_len.to_be_bytes());
    packet.extend_from_slice(&[next_header, hop_limit]);
    packet.extend_from_slice(&source.octets());
    packet.extend_from_slice(&destination.octets());
    packet.extend_from_slice(payload);
    packet
}

fn checksum(bytes: &[u8]) -> u32 {
    bytes.chunks_exact(2).fold(0_u32, |sum, word| {
        sum + u32::from(u16::from_be_bytes([word[0], word[1]]))
    }) + bytes
        .chunks_exact(2)
        .remainder()
        .first()
        .map_or(0, |byte| u32::from(*byte) << 8)
}

fn icmpv6_checksum(source: Ipv6Addr, destination: Ipv6Addr, message: &[u8]) -> u16 {
    let mut pseudo_header = Vec::with_capacity(40 + message.len());
    pseudo_header.extend_from_slice(&source.octets());
    pseudo_header.extend_from_slice(&destination.octets());
    pseudo_header.extend_from_slice(&u32::try_from(message.len()).unwrap().to_be_bytes());
    pseudo_header.extend_from_slice(&[0, 0, 0, 58]);
    pseudo_header.extend_from_slice(message);

    let mut sum = checksum(&pseudo_header);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap()
}

fn icmpv6_packet(
    source_iid: u16,
    destination_iid: u16,
    message_type: u8,
    code: u8,
    word: u32,
    hop_limit: u8,
    payload: &[u8],
) -> Vec<u8> {
    let source = address(source_iid);
    let destination = address(destination_iid);
    let mut message = Vec::with_capacity(8 + payload.len());
    message.extend_from_slice(&[message_type, code, 0, 0]);
    message.extend_from_slice(&word.to_be_bytes());
    message.extend_from_slice(payload);
    let value = icmpv6_checksum(source, destination, &message);
    message[2..4].copy_from_slice(&value.to_be_bytes());
    ipv6_packet(source, destination, 58, hop_limit, &message)
}

fn coap_packet(option_11: u8, option_12: u8) -> Vec<u8> {
    let message = CoapMessage::from_parts(
        1,
        0,
        1,
        0x1234,
        vec![0xaa, 0xbb],
        vec![
            CoapOption::new(11, vec![option_11]).unwrap(),
            CoapOption::new(12, vec![option_12]).unwrap(),
        ],
        b"OK".to_vec(),
    )
    .unwrap();
    Ipv6UdpCoapPacket::new(address(1), address(2), 5683, 5683, &message.to_vec())
        .unwrap()
        .to_vec()
}

fn core_packets() -> Vec<(u64, Direction, Position, Vec<u8>)> {
    let embedded_udp = udp_packet(1, 2, 5683, 5683, 255, &[]);
    let echo = icmpv6_packet(1, 2, 128, 0, 0x1234_0001, 64, b"ping");
    let destination_unreachable = icmpv6_packet(2, 1, 1, 4, 0, 32, &embedded_udp);
    let packet_too_big = icmpv6_packet(2, 1, 2, 0, 0x500, 32, &embedded_udp);
    let parameter_problem = icmpv6_packet(2, 1, 4, 0, 0x18, 32, &embedded_udp);
    let no_compression = ipv6_packet(address(1), address(2), 59, 64, b"raw!");

    vec![
        (16, Direction::Up, Position::Core, coap_packet(99, 141)),
        (
            17,
            Direction::Up,
            Position::Core,
            udp_packet(1, 2, 5683, 5683, 64, b"unread"),
        ),
        (
            18,
            Direction::Up,
            Position::Core,
            udp_packet(1, 2, 5684, 5683, 64, b"abcdefghijklmn"),
        ),
        (
            19,
            Direction::Up,
            Position::Core,
            udp_packet(1, 2, 5685, 5683, 64, b"hello"),
        ),
        (20, Direction::Up, Position::Core, echo),
        (
            21,
            Direction::Down,
            Position::Device,
            destination_unreachable,
        ),
        (22, Direction::Down, Position::Device, packet_too_big),
        (23, Direction::Down, Position::Device, parameter_problem),
        (
            24,
            Direction::Up,
            Position::Core,
            udp_packet(1, 2, 5686, 5683, 64, b"external"),
        ),
        (25, Direction::Up, Position::Core, no_compression),
    ]
}

#[derive(Debug)]
struct CoreIidProvider;

impl ExternalValueProvider for CoreIidProvider {
    fn value(
        &self,
        field: &FieldRef,
        _direction: Direction,
        bit_len: usize,
    ) -> schc_core::Result<Vec<u8>> {
        assert_eq!(bit_len, 64);
        match field {
            FieldRef::Ipv6("fid-ipv6-deviid") => Ok([0, 0, 0, 0, 0, 0, 0, 1].to_vec()),
            FieldRef::Ipv6("fid-ipv6-appiid") => Ok([0, 0, 0, 0, 0, 0, 0, 2].to_vec()),
            other => panic!("unexpected external field {other:?}"),
        }
    }
}

fn decompress(
    context: &RuleContext,
    rule_id: u64,
    position: Position,
    bytes: &[u8],
    bit_len: usize,
) -> Vec<u8> {
    if rule_id == 24 {
        Decompressor::with_external_value_provider(context.clone(), Arc::new(CoreIidProvider))
            .unwrap()
            .decompress_with_bit_len(position, bytes, bit_len)
            .unwrap()
    } else {
        Decompressor::new(context.clone())
            .unwrap()
            .decompress_with_bit_len(position, bytes, bit_len)
            .unwrap()
    }
}

fn assert_core_round_trip(
    context: &RuleContext,
    rule_id: u64,
    direction: Direction,
    position: Position,
    packet: &[u8],
) {
    let compressor = Compressor::new(context.clone()).unwrap();
    let compressed = compressor.compress(direction, packet).unwrap();
    assert_eq!(compressed.rule_id().value(), rule_id);

    let restored = decompress(
        context,
        rule_id,
        position,
        compressed.bytes(),
        compressed.bit_len(),
    );
    assert_eq!(restored, packet);

    let canonical = compressor.compress(direction, &restored).unwrap();
    assert_eq!(canonical.rule_id(), compressed.rule_id());
    assert_eq!(canonical.bytes(), compressed.bytes());
    assert_eq!(canonical.bit_len(), compressed.bit_len());
}

#[test]
fn core_sor_selects_and_round_trips_all_ten_rules_canonically() {
    let context = load_context();
    let loaded_rule_ids: BTreeSet<u64> = context
        .rules()
        .rules()
        .iter()
        .map(|rule| rule.id().value())
        .collect();
    let cases = core_packets();
    let case_rule_ids: BTreeSet<u64> = cases.iter().map(|(rule, _, _, _)| *rule).collect();

    assert_eq!(loaded_rule_ids, (16..=25).collect());
    assert_eq!(case_rule_ids, loaded_rule_ids);
    for (rule_id, direction, position, packet) in cases {
        assert_core_round_trip(&context, rule_id, direction, position, &packet);
    }
}

#[test]
fn core_rule_16_coap_mappings_round_trip_each_table_member() {
    let context = load_context();
    for (option_11, option_12) in [(99, 141), (115, 142)] {
        assert_core_round_trip(
            &context,
            16,
            Direction::Up,
            Position::Core,
            &coap_packet(option_11, option_12),
        );
    }
}

#[test]
fn core_rule_19_sends_the_udp_checksum_and_round_trips_payload() {
    let context = load_context();
    let mut packet = udp_packet(1, 2, 5685, 5683, 64, b"hello");
    packet[46..48].copy_from_slice(&[0x12, 0x34]);
    let compressed = Compressor::new(context.clone())
        .unwrap()
        .compress(Direction::Up, &packet)
        .unwrap();
    assert_eq!(compressed.rule_id().value(), 19);

    let restored = Decompressor::new(context)
        .unwrap()
        .decompress_with_bit_len(Position::Core, compressed.bytes(), compressed.bit_len())
        .unwrap();
    assert_eq!(restored, packet);
    assert_eq!(&restored[46..48], &[0x12, 0x34]);
}
