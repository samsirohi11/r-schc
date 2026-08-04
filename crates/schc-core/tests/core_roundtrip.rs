use schc_core::bit::BitWriter;
use schc_core::{
    Compressor, Decompressor, Direction, Position, RuleContext, SchcError, SidRegistry,
};

/// Builds an expected no-compression datagram by bit-packing the rule ID
/// followed by the original packet bytes. This mirrors the SCHC no-compression
/// rule layout: the rule ID is written most-significant-bit first and the
/// packet bytes follow with zero-bit padding to the next byte boundary.
fn expected_no_compression(rule_id_value: u64, rule_id_bits: usize, packet: &[u8]) -> Vec<u8> {
    let mut writer = BitWriter::new();
    writer.write_bits(rule_id_value, rule_id_bits).unwrap();
    for byte in packet {
        writer.write_bits(u64::from(*byte), 8).unwrap();
    }
    writer.to_vec()
}

/// A no-compression rule context with a byte-aligned 8-bit rule ID.
fn no_compression_byte_aligned_context() -> RuleContext {
    let registry = SidRegistry::default();
    let json = r#"
    {
      "rules": [{
        "rule_id": 66,
        "rule_id_length": 8,
        "nature": "no-compression",
        "fields": []
      }]
    }
    "#;
    RuleContext::from_json_str(json, registry).unwrap()
}

/// A zero-entry compression rule that carries the complete packet as residue.
fn empty_compression_context() -> RuleContext {
    let registry = SidRegistry::default();
    let json = r#"
    {
      "rules": [{
        "rule_id": 16,
        "rule_id_length": 8,
        "nature": "compression",
        "fields": []
      }]
    }
    "#;
    RuleContext::from_json_str(json, registry).unwrap()
}

/// A no-compression rule context with a non-byte-aligned 4-bit rule ID.
fn no_compression_non_byte_aligned_context() -> RuleContext {
    let registry = SidRegistry::default();
    let json = r#"
    {
      "rules": [{
        "rule_id": 3,
        "rule_id_length": 4,
        "nature": "no-compression",
        "fields": []
      }]
    }
    "#;
    RuleContext::from_json_str(json, registry).unwrap()
}

/// A rule context containing both a compression rule and a no-compression
/// fallback rule. The no-compression rule must only be selected when no
/// compression rule matches.
fn compression_with_no_compression_fallback_context() -> RuleContext {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [
        {
          "rule_id": 3,
          "rule_id_length": 4,
          "fields": [
            { "field": "fid-ipv6-version", "length_bits": 4, "direction": "bi", "target": "06", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-trafficclass", "length_bits": 8, "direction": "bi", "target": "00", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-flowlabel", "length_bits": 20, "direction": "bi", "target": "000000", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-payload-length", "length_bits": 16, "direction": "bi", "target": null, "mo": "ignore", "cda": "compute" },
            { "field": "fid-ipv6-nextheader", "length_bits": 8, "direction": "bi", "target": "11", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-hoplimit", "length_bits": 8, "direction": "bi", "target": "40", "mo": "ignore", "cda": "value-sent" },
            { "field": "fid-ipv6-devprefix", "length_bits": 64, "direction": "bi", "target": "20010db800000000", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-deviid", "length_bits": 64, "direction": "bi", "target": "0000000000000001", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-appprefix", "length_bits": 64, "direction": "bi", "target": "20010db800000000", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-appiid", "length_bits": 64, "direction": "bi", "target": "0000000000000002", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-udp-dev-port", "length_bits": 16, "direction": "up", "target": "1633", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-udp-app-port", "length_bits": 16, "direction": "up", "target": "1633", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-udp-length", "length_bits": 16, "direction": "bi", "target": null, "mo": "ignore", "cda": "compute" },
            { "field": "fid-udp-checksum", "length_bits": 16, "direction": "bi", "target": null, "mo": "ignore", "cda": "compute" },
            { "field": "fid-coap-version", "length_bits": 2, "direction": "bi", "target": "01", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-coap-type", "length_bits": 2, "direction": "bi", "target": "00", "mo": "ignore", "cda": "value-sent" },
            { "field": "fid-coap-tkl", "length_bits": 4, "direction": "bi", "target": "00", "mo": "ignore", "cda": "value-sent" },
            { "field": "fid-coap-code", "length_bits": 8, "direction": "bi", "target": "01", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-coap-mid", "length_bits": 16, "direction": "bi", "target": null, "mo": "ignore", "cda": "value-sent" }
          ]
        },
        { "rule_id": 15, "rule_id_length": 4, "nature": "no-compression", "fields": [] }
      ]
    }
    "#;
    RuleContext::from_json_str(json, registry).unwrap()
}

#[test]
fn no_compression_byte_and_non_byte_aligned_cases_round_trip_exactly() {
    let packet = coap_get_packet();
    let cases = [
        (
            "byte-aligned rule ID",
            no_compression_byte_aligned_context(),
            66,
            8,
        ),
        (
            "non-byte-aligned rule ID",
            no_compression_non_byte_aligned_context(),
            3,
            4,
        ),
    ];
    for (label, context, rule_id, rule_id_bits) in cases {
        let compressed = Compressor::new(context.clone())
            .unwrap_or_else(|error| panic!("{label}: compressor: {error}"))
            .compress(Direction::Up, &packet)
            .unwrap_or_else(|error| panic!("{label}: compression: {error}"));
        let expected = expected_no_compression(rule_id, rule_id_bits, &packet);
        assert_eq!(
            compressed.bytes(),
            expected,
            "{label}: compressed bytes changed"
        );
        assert_eq!(
            compressed.bit_len(),
            rule_id_bits + packet.len() * 8,
            "{label}: meaningful bit length changed"
        );
        let restored = Decompressor::new(context)
            .unwrap_or_else(|error| panic!("{label}: decompressor: {error}"))
            .decompress(Position::Core, compressed.bytes())
            .unwrap_or_else(|error| panic!("{label}: decompression: {error}"));
        assert_eq!(restored, packet, "{label}: reconstructed packet changed");
    }
}

#[test]
fn empty_compression_rule_round_trip_carries_complete_packet() {
    let context = empty_compression_context();
    let packet = coap_get_packet();

    let compressed = Compressor::new(context.clone())
        .unwrap()
        .compress(Direction::Up, &packet)
        .unwrap();
    let restored = Decompressor::new(context)
        .unwrap()
        .decompress(Position::Core, compressed.bytes())
        .unwrap();

    assert_eq!(compressed.rule_id(), schc_core::RuleId::new(16, 8));
    assert_eq!(compressed.bytes(), expected_no_compression(16, 8, &packet));
    assert_eq!(restored, packet);
}

#[test]
fn no_compression_compresses_arbitrary_non_ipv6_bytes() {
    let context = no_compression_non_byte_aligned_context();
    let packet = b"raw\0bytes".to_vec();

    let compressed = Compressor::new(context.clone())
        .unwrap()
        .compress(Direction::Up, &packet)
        .unwrap();

    let expected = expected_no_compression(3, 4, &packet);
    assert_eq!(compressed.bytes(), expected);
    assert_eq!(compressed.bit_len(), 4 + packet.len() * 8);

    let restored = Decompressor::new(context)
        .unwrap()
        .decompress(Position::Core, compressed.bytes())
        .unwrap();
    assert_eq!(restored, packet);
}

#[test]
fn no_compression_round_trips_malformed_ipv6_udp_bytes_opaquely() {
    let context = no_compression_byte_aligned_context();
    let packet = hex::decode(
        "600000000008114000000000000000000000000000000000000000000000000000000000000000000001163300000000",
    )
    .unwrap();

    let compressed = Compressor::new(context.clone())
        .unwrap()
        .compress(Direction::Up, &packet)
        .unwrap();
    let restored = Decompressor::new(context)
        .unwrap()
        .decompress(Position::Core, compressed.bytes())
        .unwrap();

    assert_eq!(restored, packet);
}

#[test]
fn no_compression_fallback_wraps_non_ipv6_packet() {
    let context = compression_with_no_compression_fallback_context();
    let packet = b"not an IPv6 packet".to_vec();

    let compressed = Compressor::new(context.clone())
        .unwrap()
        .compress(Direction::Up, &packet)
        .unwrap();

    let expected = expected_no_compression(15, 4, &packet);
    assert_eq!(compressed.bytes(), expected);
    assert_eq!(compressed.bit_len(), 4 + packet.len() * 8);

    let restored = Decompressor::new(context)
        .unwrap()
        .decompress(Position::Core, compressed.bytes())
        .unwrap();
    assert_eq!(restored, packet);
}

#[test]
fn no_compression_datagram_with_only_padding_returns_empty_packet() {
    let context = no_compression_non_byte_aligned_context();
    let decompressor = Decompressor::new(context).unwrap();

    // A 4-bit rule ID followed by four zero padding bits, with no packet bytes.
    let datagram = [0x30];

    let restored = decompressor.decompress(Position::Core, &datagram).unwrap();

    assert!(restored.is_empty());
}

#[test]
fn no_compression_fallback_selected_only_when_no_compression_rule_matches() {
    let context = compression_with_no_compression_fallback_context();
    let compressor = Compressor::new(context.clone()).unwrap();
    let packet = coap_get_packet();

    // The matching compression rule (rule ID 3) produces a shorter datagram
    // than the no-compression fallback, so it must be selected.
    let compressed = compressor.compress(Direction::Up, &packet).unwrap();
    assert_eq!(compressed.bytes()[0] >> 4, 0b0011);

    // A packet that does not match the compression rule must fall back to the
    // no-compression rule (rule ID 15).
    let mut mismatched = packet.clone();
    mismatched[6] = 0x3a;
    let fallback = compressor.compress(Direction::Up, &mismatched).unwrap();
    assert_eq!(fallback.bytes()[0] >> 4, 0b1111);
    let restored = Decompressor::new(context)
        .unwrap()
        .decompress(Position::Core, fallback.bytes())
        .unwrap();
    assert_eq!(restored, mismatched);
}

#[test]
fn exact_bit_api_rejects_sub_byte_padding_inside_meaningful_boundary() {
    let decompressor = Decompressor::new(no_compression_non_byte_aligned_context()).unwrap();
    let error = decompressor
        .decompress_with_bit_len(Position::Core, &[0x30], 8)
        .unwrap_err();
    assert!(
        matches!(error, SchcError::InvalidResidue(reason) if reason.contains("not byte aligned"))
    );
}

#[test]
fn nonzero_padding_is_typed_and_identifies_padding() {
    let context = no_compression_non_byte_aligned_context();
    let decompressor = Decompressor::new(context).unwrap();

    // A 4-bit rule ID followed by four nonzero padding bits, with no packet
    // bytes. The nonzero padding must be rejected.
    let error = decompressor
        .decompress(Position::Core, &[0x3f])
        .unwrap_err();
    assert!(
        matches!(error, SchcError::InvalidResidue(_)),
        "non-zero padding must return InvalidResidue"
    );
    let message = error.to_string();
    assert!(
        message.contains("padding"),
        "non-zero padding error must identify padding, got: {message}"
    );
}

fn sid_fixture() -> &'static str {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/core/ietf-schc@2026-05-07.sid"
    )
}

fn coap_get_packet() -> Vec<u8> {
    hex::decode(
        "60000000000c114020010db8000000000000000000000001\
         20010db800000000000000000000000216331633000c37d0\
         4001002a",
    )
    .unwrap()
}

fn canonical_context() -> RuleContext {
    let sid = SidRegistry::load_path(canonical_sid_fixture()).unwrap();
    let sor = std::fs::read(canonical_sor_fixture()).unwrap();
    RuleContext::from_cbor_slice(&sor, sid).unwrap()
}

fn canonical_sid_fixture() -> &'static str {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/core/ietf-schc@2026-05-07.sid"
    )
}

fn canonical_sor_fixture() -> &'static str {
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/core/core.sor")
}

fn canonical_unread_payload_packet() -> Vec<u8> {
    hex::decode(
        "60000000000e114020010db8000000000000000000000001\
         20010db800000000000000000000000216331633000e2ebf\
         756e72656164",
    )
    .unwrap()
}

#[test]
fn canonical_udp_header_only_rule_round_trips_unread_payload() {
    let context = canonical_context();
    let packet = canonical_unread_payload_packet();

    let compressed = Compressor::new(context.clone())
        .unwrap()
        .compress(Direction::Up, &packet)
        .unwrap();
    assert_eq!(
        compressed.bytes(),
        &[0x11, b'u', b'n', b'r', b'e', b'a', b'd']
    );
    assert_eq!(compressed.bit_len(), 56);

    let restored = Decompressor::new(context)
        .unwrap()
        .decompress_with_bit_len(Position::Core, compressed.bytes(), compressed.bit_len())
        .unwrap();
    assert_eq!(restored, packet);
}

#[test]
fn compressor_reports_no_matching_rule_for_equal_mismatch() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [{
        "rule_id": 1,
        "rule_id_length": 4,
        "fields": [
          { "field": "fid-ipv6-nextheader", "length_bits": 8, "direction": "bi", "target": "11", "mo": "equal", "cda": "not-sent" }
        ]
      }]
    }
    "#;
    let context = RuleContext::from_json_str(json, registry).unwrap();
    let compressor = Compressor::new(context).unwrap();
    let mut packet = coap_get_packet();
    packet[6] = 0x3a;

    let error = compressor.compress(Direction::Up, &packet).unwrap_err();

    assert!(matches!(error, SchcError::NoMatchingRule));
}

/// A rule set with two rules that share bidirectional IPv6 and CoAP header
/// fields but diverge by UDP port direction: rule 1 matches uplink packets,
/// rule 2 matches downlink packets. Both rules are complete (they account for
/// every byte of the packet) so the compressor can accept a matching packet.
fn direction_split_context() -> RuleContext {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [
        {
          "rule_id": 1,
          "rule_id_length": 4,
          "fields": [
            { "field": "fid-ipv6-version", "length_bits": 4, "direction": "bi", "target": "06", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-trafficclass", "length_bits": 8, "direction": "bi", "target": "00", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-flowlabel", "length_bits": 20, "direction": "bi", "target": "000000", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-payload-length", "length_bits": 16, "direction": "bi", "target": null, "mo": "ignore", "cda": "compute" },
            { "field": "fid-ipv6-nextheader", "length_bits": 8, "direction": "bi", "target": "11", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-hoplimit", "length_bits": 8, "direction": "bi", "target": "40", "mo": "ignore", "cda": "value-sent" },
            { "field": "fid-ipv6-devprefix", "length_bits": 64, "direction": "bi", "target": "20010db800000000", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-deviid", "length_bits": 64, "direction": "bi", "target": "0000000000000001", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-appprefix", "length_bits": 64, "direction": "bi", "target": "20010db800000000", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-appiid", "length_bits": 64, "direction": "bi", "target": "0000000000000002", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-udp-dev-port", "length_bits": 16, "direction": "up", "target": "1633", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-udp-app-port", "length_bits": 16, "direction": "up", "target": "1633", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-udp-length", "length_bits": 16, "direction": "bi", "target": null, "mo": "ignore", "cda": "compute" },
            { "field": "fid-udp-checksum", "length_bits": 16, "direction": "bi", "target": null, "mo": "ignore", "cda": "compute" },
            { "field": "fid-coap-version", "length_bits": 2, "direction": "bi", "target": "01", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-coap-type", "length_bits": 2, "direction": "bi", "target": "00", "mo": "ignore", "cda": "value-sent" },
            { "field": "fid-coap-tkl", "length_bits": 4, "direction": "bi", "target": "00", "mo": "ignore", "cda": "value-sent" },
            { "field": "fid-coap-code", "length_bits": 8, "direction": "bi", "target": "01", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-coap-mid", "length_bits": 16, "direction": "bi", "target": null, "mo": "ignore", "cda": "value-sent" }
          ]
        },
        {
          "rule_id": 2,
          "rule_id_length": 4,
          "fields": [
            { "field": "fid-ipv6-version", "length_bits": 4, "direction": "bi", "target": "06", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-trafficclass", "length_bits": 8, "direction": "bi", "target": "00", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-flowlabel", "length_bits": 20, "direction": "bi", "target": "000000", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-payload-length", "length_bits": 16, "direction": "bi", "target": null, "mo": "ignore", "cda": "compute" },
            { "field": "fid-ipv6-nextheader", "length_bits": 8, "direction": "bi", "target": "11", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-hoplimit", "length_bits": 8, "direction": "bi", "target": "40", "mo": "ignore", "cda": "value-sent" },
            { "field": "fid-ipv6-devprefix", "length_bits": 64, "direction": "bi", "target": "20010db800000000", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-deviid", "length_bits": 64, "direction": "bi", "target": "0000000000000001", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-appprefix", "length_bits": 64, "direction": "bi", "target": "20010db800000000", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-appiid", "length_bits": 64, "direction": "bi", "target": "0000000000000002", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-udp-dev-port", "length_bits": 16, "direction": "down", "target": "1633", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-udp-app-port", "length_bits": 16, "direction": "down", "target": "1633", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-udp-length", "length_bits": 16, "direction": "bi", "target": null, "mo": "ignore", "cda": "compute" },
            { "field": "fid-udp-checksum", "length_bits": 16, "direction": "bi", "target": null, "mo": "ignore", "cda": "compute" },
            { "field": "fid-coap-version", "length_bits": 2, "direction": "bi", "target": "01", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-coap-type", "length_bits": 2, "direction": "bi", "target": "00", "mo": "ignore", "cda": "value-sent" },
            { "field": "fid-coap-tkl", "length_bits": 4, "direction": "bi", "target": "00", "mo": "ignore", "cda": "value-sent" },
            { "field": "fid-coap-code", "length_bits": 8, "direction": "bi", "target": "01", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-coap-mid", "length_bits": 16, "direction": "bi", "target": null, "mo": "ignore", "cda": "value-sent" }
          ]
        }
      ]
    }
    "#;
    RuleContext::from_json_str(json, registry).unwrap()
}

/// Uplink IPv6/UDP/CoAP packet: source is the device, destination is the
/// application. Matches rule 1 of the direction-split context.
fn direction_split_uplink_packet() -> Vec<u8> {
    hex::decode(
        "60000000000c114020010db8000000000000000000000001\
         20010db800000000000000000000000216331633000c37d0\
         4001002a",
    )
    .unwrap()
}

/// Downlink IPv6/UDP/CoAP packet: source is the application, destination is
/// the device. The IPv6 source and destination are swapped relative to the
/// uplink packet; the UDP ports remain 1633/1633, so the computed UDP checksum
/// remains valid because the pseudo-header address sum is unchanged. Matches rule 2 of
/// the direction-split context.
fn direction_split_downlink_packet() -> Vec<u8> {
    hex::decode(
        "60000000000c114020010db8000000000000000000000002\
         20010db800000000000000000000000116331633000c37d0\
         4001002a",
    )
    .unwrap()
}

#[test]
fn direction_split_selects_and_rejects_directional_rules() {
    let cases = [
        (
            "uplink selects rule 1",
            Direction::Up,
            Position::Core,
            direction_split_uplink_packet(),
            Some(1),
        ),
        (
            "downlink selects rule 2",
            Direction::Down,
            Position::Device,
            direction_split_downlink_packet(),
            Some(2),
        ),
        (
            "downlink packet rejected in uplink direction",
            Direction::Up,
            Position::Core,
            direction_split_downlink_packet(),
            None,
        ),
        (
            "uplink packet rejected in downlink direction",
            Direction::Down,
            Position::Device,
            direction_split_uplink_packet(),
            None,
        ),
    ];
    for (label, direction, position, packet, expected_rule) in cases {
        let context = direction_split_context();
        let compressor = Compressor::new(context.clone())
            .unwrap_or_else(|error| panic!("{label}: compressor: {error}"));
        if let Some(rule_id) = expected_rule {
            let compressed = compressor
                .compress(direction, &packet)
                .unwrap_or_else(|error| panic!("{label}: compression: {error}"));
            assert_eq!(
                compressed.bytes()[0] >> 4,
                rule_id,
                "{label}: selected RuleID changed"
            );
            let restored = Decompressor::new(context)
                .unwrap_or_else(|error| panic!("{label}: decompressor: {error}"))
                .decompress(position, compressed.bytes())
                .unwrap_or_else(|error| panic!("{label}: decompression: {error}"));
            assert_eq!(restored, packet, "{label}: reconstructed packet changed");
        } else {
            let Err(error) = compressor.compress(direction, &packet) else {
                panic!("{label}: directional mismatch unexpectedly compressed");
            };
            assert!(
                matches!(error, SchcError::NoMatchingRule),
                "{label}: expected NoMatchingRule, got {error:?}"
            );
        }
    }
}

#[test]
fn fragmentation_is_rejected_with_typed_errors_and_diagnostics() {
    let registry = SidRegistry::default();
    let json = r#"
    {
      "rules": [{
        "rule_id": 1,
        "rule_id_length": 8,
        "nature": "fragmentation",
        "fields": []
      }]
    }
    "#;
    let context = RuleContext::from_json_str(json, registry).unwrap();

    let compression_error = Compressor::new(context.clone())
        .unwrap()
        .compress(Direction::Up, &coap_get_packet())
        .unwrap_err();
    assert!(
        matches!(
            &compression_error,
            SchcError::UnsupportedRuleNature {
                nature: "fragmentation"
            }
        ),
        "compression must reject fragmentation with its typed error"
    );
    let compression_message = compression_error.to_string();
    assert!(
        compression_message.contains("fragmentation"),
        "compression error must identify the nature, got: {compression_message}"
    );
    assert!(
        compression_message.contains("unsupported rule nature"),
        "compression error must identify the operation, got: {compression_message}"
    );

    let decompression_error = Decompressor::new(context)
        .unwrap()
        .decompress(Position::Core, &[0x01])
        .unwrap_err();
    assert!(
        matches!(
            &decompression_error,
            SchcError::UnsupportedRuleNature {
                nature: "fragmentation"
            }
        ),
        "decompression must reject fragmentation with its typed error"
    );
    let decompression_message = decompression_error.to_string();
    assert!(
        decompression_message.contains("fragmentation"),
        "decompression error must identify the nature, got: {decompression_message}"
    );
    assert!(
        decompression_message.contains("unsupported rule nature"),
        "decompression error must identify the operation, got: {decompression_message}"
    );
}

/// Asserts that a byte-oriented SCHC Packet can recover a complete unread
/// suffix without an out-of-band meaningful bit length.
#[test]
fn padded_header_only_suffix_round_trips_without_exact_bit_length() {
    let decompressor = Decompressor::new(canonical_context()).unwrap();
    let compressed = [0x11, b'u', b'n', b'r', b'e', b'a', b'd'];
    let restored = decompressor
        .decompress(Position::Core, &compressed)
        .unwrap();

    assert_eq!(restored, canonical_unread_payload_packet());
}

/// Asserts that a mapping-index-out-of-range error message identifies the
/// mapping operation and names the offending index.
#[test]
fn mapping_index_error_identifies_mapping_and_index() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    // Rule ID 1 (4 bits) with a single mapping-sent field carrying a 3-entry
    // mapping. The index is encoded in 2 bits, so sending 0b11 (index 3) is
    // out of range for three entries (indices 0, 1, 2).
    let json = r#"
    {
      "rules": [{
        "rule_id": 1,
        "rule_id_length": 4,
        "fields": [
          { "field": "fid-ipv6-hoplimit", "length_bits": 8, "direction": "bi", "target": ["40", "41", "42"], "mo": "match-mapping", "cda": "mapping-sent" }
        ]
      }]
    }
    "#;
    let context = RuleContext::from_json_str(json, registry).unwrap();
    let decompressor = Decompressor::new(context).unwrap();

    // 0001 = rule ID 1, then 11 = mapping index 3 (out of range), then 0000
    // padding.
    let message = decompressor
        .decompress(Position::Core, &[0x1c, 0x00])
        .unwrap_err()
        .to_string();

    assert!(
        message.contains("mapping"),
        "error must identify the mapping operation, got: {message}"
    );
    assert!(
        message.contains("index 3"),
        "error must name the out-of-range index, got: {message}"
    );
}
