use schc_core::rule::LengthUnit;
use schc_core::tree::DecisionTree;
use schc_core::{
    Cda, Decompressor, DirectionSelector, FieldLength, FieldRef, MatchingOperator, Position,
    RuleContext, RuleId, RuleNature, SchcError, SidRegistry, TargetValue,
};

fn sid_fixture() -> &'static str {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/core/ietf-schc@2026-09-22.sid"
    )
}

fn sid_value(identifier: &str) -> i128 {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    i128::from(registry.sid(identifier).unwrap())
}

#[test]
fn sid_registry_reports_missing_lookup_entries() {
    let registry = SidRegistry::default();

    assert!(matches!(
        registry.sid("missing"),
        Err(SchcError::MissingSidIdentifier { identifier }) if identifier == "missing"
    ));
    assert!(matches!(
        registry.identifier(42),
        Err(SchcError::UnknownSid { sid }) if sid == 42
    ));
}

#[test]
fn json_rules_parse_nature_and_option_number_fields() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [{
        "rule_id": 6,
        "rule_id_length": 4,
        "nature": "no-compression",
        "fields": [
          { "field": "coap-option(17)", "length": { "type": "variable", "unit": "bytes" }, "direction": "down", "target": ["8e"], "mo": "match-mapping", "cda": "mapping-sent" },
          { "field": "fid-payload", "length": { "type": "variable", "unit": "bytes" }, "direction": "bi", "target": null, "mo": "ignore", "cda": "value-sent" }
        ]
      }]
    }
    "#;

    let context = RuleContext::from_json_str(json, registry).unwrap();
    let rule = &context.rules().rules()[0];

    assert_eq!(rule.nature(), RuleNature::NoCompression);
    assert_eq!(rule.fields()[0].field, FieldRef::CoapOption { number: 17 });
    assert_eq!(rule.fields()[0].direction, DirectionSelector::Down);
    assert_eq!(rule.fields()[1].field, FieldRef::Payload);
}

#[test]
fn json_rule_rejects_explicit_rule_action_and_action_values() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    for (label, member) in [
        ("explicit forward action", r#""action":"action-forward""#),
        (
            "explicit non-forward action",
            r#""action":"action-proxy-ping""#,
        ),
        ("null action", r#""action":null"#),
        ("empty action-value", r#""action-value":[]"#),
    ] {
        let json =
            format!(r#"{{"rules":[{{"rule_id":1,"rule_id_length":4,"fields":[],{member}}}]}}"#);
        assert!(
            RuleContext::from_json_str(&json, registry.clone()).is_err(),
            "{label} was silently accepted"
        );
    }
}

#[test]
fn json_null_and_numeric_zero_targets_remain_distinct() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [{
        "rule_id": 1,
        "rule_id_length": 4,
        "fields": [
          { "field": "fid-ipv6-trafficclass", "length_bits": 8, "direction": "bi", "target": null, "mo": "ignore", "cda": "value-sent" },
          { "field": "fid-ipv6-hoplimit", "length_bits": 8, "direction": "bi", "target": "00", "mo": "equal", "cda": "not-sent" }
        ]
      }]
    }
    "#;

    let context = RuleContext::from_json_str(json, registry).unwrap();
    let fields = context.rules().rules()[0].fields();
    assert_eq!(fields[0].target, TargetValue::None);
    assert_eq!(fields[1].target, TargetValue::Bytes(vec![0]));
}

#[test]
fn json_management_nature_alias_and_exact_rule_lookup_are_supported() {
    for nature in ["management", "nature-management"] {
        let registry = SidRegistry::load_path(sid_fixture()).unwrap();
        let json = format!(
            r#"{{"rules":[{{"rule_id":3,"rule_id_length":4,"nature":"{nature}","fields":[]}}]}}"#
        );
        let context = RuleContext::from_json_str(&json, registry).unwrap();
        assert_eq!(
            context.find_rule(RuleId::new(3, 4)).unwrap().nature(),
            RuleNature::Management
        );
        assert!(context.find_rule(RuleId::new(3, 5)).is_none());
    }
}

#[test]
fn no_compression_rule_decompresses_to_packet_bytes() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [{
        "rule_id": 1,
        "rule_id_length": 4,
        "nature": "no-compression",
        "fields": []
      }]
    }
    "#;
    let context = RuleContext::from_json_str(json, registry).unwrap();

    // The 4-bit rule ID 0001 is followed by a full packet byte (0x20) and
    // four zero padding bits: 0001_0010_0000_0000 = 0x12 0x00.
    let restored = Decompressor::new(context)
        .unwrap()
        .decompress(Position::Core, &[0x12, 0x00])
        .unwrap();

    assert_eq!(restored, [0x20]);
}

#[test]
fn detailed_padded_and_exact_bit_wrappers_report_the_same_rule() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json =
        r#"{"rules":[{"rule_id":1,"rule_id_length":4,"nature":"no-compression","fields":[]}] }"#;
    let context = RuleContext::from_json_str(json, registry).unwrap();
    let decompressor = Decompressor::new(context).unwrap();

    let detailed = decompressor
        .decompress_detailed(Position::Core, &[0x12, 0x00])
        .unwrap();
    assert_eq!(detailed.packet(), &[0x20]);
    assert_eq!(detailed.rule_id(), RuleId::new(1, 4));
    assert_eq!(
        decompressor
            .decompress(Position::Core, &[0x12, 0x00])
            .unwrap(),
        detailed.packet()
    );

    let exact = decompressor
        .decompress_with_bit_len_detailed(Position::Core, &[0x12, 0x00], 12)
        .unwrap();
    assert_eq!(exact.packet(), detailed.packet());
    assert_eq!(exact.rule_id(), detailed.rule_id());
    assert_eq!(
        decompressor
            .decompress_with_bit_len(Position::Core, &[0x12, 0x00], 12)
            .unwrap(),
        exact.packet()
    );
}

#[test]
fn json_rule_rejects_compute_for_non_computable_fields() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [{
        "rule_id": 1,
        "rule_id_length": 4,
        "fields": [
          { "field": "fid-ipv6-hoplimit", "length_bits": 8, "direction": "bi", "target": null, "mo": "ignore", "cda": "compute" }
        ]
      }]
    }
    "#;

    assert!(matches!(
        RuleContext::from_json_str(json, registry),
        Err(SchcError::InvalidRuleField { .. })
    ));
}

#[test]
fn json_rule_rejects_non_byte_aligned_generic_payload() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [{
        "rule_id": 1,
        "rule_id_length": 4,
        "fields": [
          { "field": "fid-payload", "length_bits": 7, "direction": "bi", "target": null, "mo": "ignore", "cda": "value-sent" }
        ]
      }]
    }
    "#;

    assert!(matches!(
        RuleContext::from_json_str(json, registry),
        Err(SchcError::InvalidRuleField { .. })
    ));
}

#[test]
fn json_rules_load_dynamic_field_lengths_and_positions() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [{
        "rule_id": 9,
        "rule_id_length": 4,
        "fields": [
          { "field": "fid-coap-tkl", "length": { "type": "fixed", "bits": 4 }, "field_position": 1, "direction": "bi", "target": null, "mo": "ignore", "cda": "value-sent" },
          { "field": "fid-coap-token", "length": { "type": "token-length" }, "field_position": 1, "direction": "bi", "target": null, "mo": "ignore", "cda": "value-sent" },
          { "field": "fid-payload", "length": { "type": "variable", "unit": "bytes" }, "field_position": 1, "direction": "bi", "target": null, "mo": "ignore", "cda": "value-sent" },
          { "field": "coap-option(11)", "length": { "type": "from-previous", "entry_index": 2, "unit": "bytes" }, "field_position": 2, "direction": "bi", "target": null, "mo": "ignore", "cda": "value-sent" }
        ]
      }]
    }
    "#;

    let context = RuleContext::from_json_str(json, registry).unwrap();
    let fields = context.rules().rules()[0].fields();

    assert_eq!(fields[0].length, FieldLength::FixedBits(4));
    assert_eq!(fields[0].field_position, 1);
    assert_eq!(fields[1].length, FieldLength::TokenLength);
    assert_eq!(fields[2].length, FieldLength::VariableBytes);
    assert_eq!(
        fields[3].length,
        FieldLength::FromPreviousField {
            entry_index: 2,
            unit: LengthUnit::Bytes,
        }
    );
    assert_eq!(fields[3].field_position, 2);
}

#[test]
fn decision_tree_builds_from_rule_context() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [{
        "rule_id": 3,
        "rule_id_length": 4,
        "fields": [
          { "field": "fid-ipv6-version", "length_bits": 4, "direction": "bi", "target": "06", "mo": "equal", "cda": "not-sent" },
          { "field": "fid-udp-length", "length_bits": 16, "direction": "bi", "target": null, "mo": "ignore", "cda": "compute" }
        ]
      }]
    }
    "#;
    let context = RuleContext::from_json_str(json, registry).unwrap();
    assert_eq!(context.rules().rules().len(), 1);
    assert_eq!(context.rules().rules()[0].id().value(), 3);
    assert_eq!(context.rules().rules()[0].id().bit_len(), 4);
    assert_eq!(context.rules().rules()[0].fields().len(), 2);

    let tree = DecisionTree::build(context.rules()).unwrap();

    assert!(tree.branch_count() > 0);
}

#[test]
fn decision_tree_keeps_branches_with_different_next_fields_separate() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [
        {
          "rule_id": 1,
          "rule_id_length": 4,
          "fields": [
            { "field": "fid-ipv6-version", "length_bits": 4, "direction": "bi", "target": "06", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-nextheader", "length_bits": 8, "direction": "bi", "target": "11", "mo": "equal", "cda": "not-sent" }
          ]
        },
        {
          "rule_id": 2,
          "rule_id_length": 4,
          "fields": [
            { "field": "fid-ipv6-version", "length_bits": 4, "direction": "bi", "target": "06", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-hoplimit", "length_bits": 8, "direction": "bi", "target": "40", "mo": "equal", "cda": "not-sent" }
          ]
        }
      ]
    }
    "#;
    let context = RuleContext::from_json_str(json, registry).unwrap();

    let tree = DecisionTree::build(context.rules()).unwrap();

    assert_eq!(tree.nodes()[0].branches.len(), 2);
}

#[test]
fn decision_tree_keeps_uplink_and_downlink_branches_separate() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [
        {
          "rule_id": 1,
          "rule_id_length": 4,
          "fields": [
            { "field": "fid-ipv6-version", "length_bits": 4, "direction": "bi", "target": "06", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-udp-dev-port", "length_bits": 16, "direction": "up", "target": "1633", "mo": "equal", "cda": "not-sent" }
          ]
        },
        {
          "rule_id": 2,
          "rule_id_length": 4,
          "fields": [
            { "field": "fid-ipv6-version", "length_bits": 4, "direction": "bi", "target": "06", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-udp-dev-port", "length_bits": 16, "direction": "down", "target": "1633", "mo": "equal", "cda": "not-sent" }
          ]
        }
      ]
    }
    "#;
    let context = RuleContext::from_json_str(json, registry).unwrap();

    let tree = DecisionTree::build(context.rules()).unwrap();

    // The shared bidirectional IPv6 version field produces one branch at the
    // root. The UDP device port diverges by direction at depth 1, so the
    // second-level node must carry two distinct branches: one uplink-only and
    // one downlink-only. They must not collapse into a single branch.
    assert_eq!(tree.nodes()[0].branches.len(), 1);
    let next = tree.nodes()[0].branches[0].next;
    let divergence = &tree.nodes()[next];
    assert_eq!(divergence.branches.len(), 2);
    let directions: Vec<DirectionSelector> =
        divergence.branches.iter().map(|b| b.direction).collect();
    assert!(directions.contains(&DirectionSelector::Up));
    assert!(directions.contains(&DirectionSelector::Down));
    assert!(!directions.contains(&DirectionSelector::Bidirectional));
}

#[test]
fn decision_tree_keeps_bi_branch_distinct_from_directional_branches() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [
        {
          "rule_id": 1,
          "rule_id_length": 4,
          "fields": [
            { "field": "fid-ipv6-version", "length_bits": 4, "direction": "bi", "target": "06", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-hoplimit", "length_bits": 8, "direction": "bi", "target": "40", "mo": "equal", "cda": "not-sent" }
          ]
        },
        {
          "rule_id": 2,
          "rule_id_length": 4,
          "fields": [
            { "field": "fid-ipv6-version", "length_bits": 4, "direction": "bi", "target": "06", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-hoplimit", "length_bits": 8, "direction": "up", "target": "40", "mo": "equal", "cda": "not-sent" }
          ]
        },
        {
          "rule_id": 3,
          "rule_id_length": 4,
          "fields": [
            { "field": "fid-ipv6-version", "length_bits": 4, "direction": "bi", "target": "06", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-hoplimit", "length_bits": 8, "direction": "down", "target": "40", "mo": "equal", "cda": "not-sent" }
          ]
        }
      ]
    }
    "#;
    let context = RuleContext::from_json_str(json, registry).unwrap();

    let tree = DecisionTree::build(context.rules()).unwrap();

    // At the divergence depth the bidirectional, uplink-only, and
    // downlink-only hop-limit branches must remain three distinct branches.
    // The bidirectional branch is shared by both directions, but it must not
    // absorb the directional branches.
    let next = tree.nodes()[0].branches[0].next;
    let divergence = &tree.nodes()[next];
    assert_eq!(divergence.branches.len(), 3);
    let mut directions: Vec<DirectionSelector> =
        divergence.branches.iter().map(|b| b.direction).collect();
    directions.sort_by_key(|d| match d {
        DirectionSelector::Bidirectional => 0,
        DirectionSelector::Up => 1,
        DirectionSelector::Down => 2,
    });
    assert_eq!(
        directions,
        vec![
            DirectionSelector::Bidirectional,
            DirectionSelector::Up,
            DirectionSelector::Down,
        ]
    );
}

#[test]
fn decision_tree_keeps_direction_split_branches_with_different_next_fields_separate() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [
        {
          "rule_id": 1,
          "rule_id_length": 4,
          "fields": [
            { "field": "fid-ipv6-version", "length_bits": 4, "direction": "bi", "target": "06", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-hoplimit", "length_bits": 8, "direction": "up", "target": "40", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-udp-dev-port", "length_bits": 16, "direction": "up", "target": "1633", "mo": "equal", "cda": "not-sent" }
          ]
        },
        {
          "rule_id": 2,
          "rule_id_length": 4,
          "fields": [
            { "field": "fid-ipv6-version", "length_bits": 4, "direction": "bi", "target": "06", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-ipv6-hoplimit", "length_bits": 8, "direction": "down", "target": "40", "mo": "equal", "cda": "not-sent" },
            { "field": "fid-coap-code", "length_bits": 8, "direction": "down", "target": "02", "mo": "equal", "cda": "not-sent" }
          ]
        }
      ]
    }
    "#;
    let context = RuleContext::from_json_str(json, registry).unwrap();

    let tree = DecisionTree::build(context.rules()).unwrap();

    // Both rules share the bidirectional IPv6 version branch. At depth 1 the
    // hop-limit branches diverge by both direction and next field: rule 1 is
    // uplink-only leading to a UDP port, rule 2 is downlink-only leading to a
    // CoAP code. They must remain two distinct branches, not collapse into a
    // single bidirectional branch.
    let next = tree.nodes()[0].branches[0].next;
    let divergence = &tree.nodes()[next];
    assert_eq!(divergence.branches.len(), 2);
    let directions: Vec<DirectionSelector> =
        divergence.branches.iter().map(|b| b.direction).collect();
    assert!(directions.contains(&DirectionSelector::Up));
    assert!(directions.contains(&DirectionSelector::Down));
    // The uplink branch leads toward a UDP port, the downlink branch toward a
    // CoAP code. Each branch targets a distinct next field.
    for branch in &divergence.branches {
        let leaf = &tree.nodes()[branch.next];
        if branch.direction == DirectionSelector::Up {
            assert_eq!(leaf.branches.len(), 1);
            assert_eq!(
                leaf.branches[0].parse.field,
                FieldRef::Udp("fid-udp-dev-port")
            );
        } else {
            assert_eq!(leaf.branches.len(), 1);
            assert_eq!(
                leaf.branches[0].parse.field,
                FieldRef::Coap("fid-coap-code")
            );
        }
    }
}

#[test]
fn cbor_rule_nature_uses_coreconf_sid_mapping() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let root = map(vec![(
        int(sid_value("/ietf-schc:schc")),
        map(vec![(
            int(23),
            array(vec![
                map(vec![
                    (int(1), int(4)),
                    (int(2), int(1)),
                    (int(3), int(sid_value("nature-no-compression"))),
                    (int(23), array(vec![])),
                ]),
                map(vec![
                    (int(1), int(4)),
                    (int(2), int(2)),
                    (int(3), int(sid_value("nature-fragmentation"))),
                    (int(23), array(vec![])),
                ]),
            ]),
        )]),
    )]);
    let mut cbor = Vec::new();
    ciborium::ser::into_writer(&root, &mut cbor).unwrap();

    let context = RuleContext::from_cbor_slice(&cbor, registry).unwrap();

    assert_eq!(
        context.rules().rules()[0].nature(),
        RuleNature::NoCompression
    );
    assert_eq!(
        context.rules().rules()[1].nature(),
        RuleNature::Fragmentation
    );
}

#[test]
fn cbor_rules_load_universal_option_fields() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let root = map(vec![(
        int(sid_value("/ietf-schc:schc")),
        map(vec![(
            int(23),
            array(vec![map(vec![
                (int(1), int(4)),
                (int(2), int(3)),
                (
                    int(23),
                    array(vec![map(vec![
                        (int(1), int(0)),
                        (int(3), int(sid_value("space-id-coap"))),
                        (int(4), int(11)),
                        (int(5), int(8)),
                        (int(7), int(sid_value("di-bidirectional"))),
                        (int(8), int(1)),
                        (int(9), target_list(vec![bytes(&[0xab])])),
                        (int(12), int(sid_value("mo-equal"))),
                        (int(16), int(sid_value("cda-not-sent"))),
                    ])]),
                ),
            ])]),
        )]),
    )]);
    let mut cbor = Vec::new();
    ciborium::ser::into_writer(&root, &mut cbor).unwrap();

    let context = RuleContext::from_cbor_slice(&cbor, registry).unwrap();
    let field = &context.rules().rules()[0].fields()[0];

    assert_eq!(field.field, FieldRef::CoapOption { number: 11 });
    assert_eq!(field.length, FieldLength::FixedBits(8));
    assert_eq!(field.direction, DirectionSelector::Bidirectional);
    assert_eq!(field.matching, MatchingOperator::Equal);
    assert_eq!(field.action, Cda::NotSent);
    assert_eq!(field.target, TargetValue::Bytes(vec![0xab]));
}

#[test]
fn cbor_rules_preserve_field_length_function_sids() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let root = map(vec![(
        int(sid_value("/ietf-schc:schc")),
        map(vec![(
            int(23),
            array(vec![map(vec![
                (int(1), int(4)),
                (int(2), int(3)),
                (
                    int(23),
                    array(vec![normal_field_with_length(
                        0,
                        sid_value("fid-coap-token"),
                        tagged(45, int(9999)),
                        sid_value("di-bidirectional"),
                        bytes(&[]),
                        sid_value("mo-ignore"),
                        sid_value("cda-value-sent"),
                    )]),
                ),
            ])]),
        )]),
    )]);
    let mut cbor = Vec::new();
    ciborium::ser::into_writer(&root, &mut cbor).unwrap();

    let context = RuleContext::from_cbor_slice(&cbor, registry).unwrap();
    let field = &context.rules().rules()[0].fields()[0];

    assert_eq!(field.length, FieldLength::FunctionSid(9999));
}

#[test]
fn cbor_rules_resolve_known_field_length_function_sids() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let root = map(vec![(
        int(sid_value("/ietf-schc:schc")),
        map(vec![(
            int(23),
            array(vec![map(vec![
                (int(1), int(4)),
                (int(2), int(3)),
                (
                    int(23),
                    array(vec![
                        normal_field_with_length(
                            0,
                            sid_value("fid-coap-token"),
                            tagged(45, int(sid_value("fl-token-length"))),
                            sid_value("di-bidirectional"),
                            bytes(&[]),
                            sid_value("mo-ignore"),
                            sid_value("cda-value-sent"),
                        ),
                        normal_field_with_length(
                            1,
                            sid_value("fid-coap-token"),
                            tagged(45, int(sid_value("fl-variable-bits"))),
                            sid_value("di-bidirectional"),
                            bytes(&[]),
                            sid_value("mo-ignore"),
                            sid_value("cda-value-sent"),
                        ),
                        normal_field_with_length_value(NormalFieldWithLengthValue {
                            entry_index: 2,
                            field_sid: sid_value("fid-payload"),
                            length: tagged(45, int(sid_value("fl-length-bytes"))),
                            length_value: int(0),
                            direction_sid: sid_value("di-bidirectional"),
                            target: bytes(&[]),
                            matching_sid: sid_value("mo-ignore"),
                            cda_sid: sid_value("cda-value-sent"),
                        }),
                    ]),
                ),
            ])]),
        )]),
    )]);
    let mut cbor = Vec::new();
    ciborium::ser::into_writer(&root, &mut cbor).unwrap();

    let context = RuleContext::from_cbor_slice(&cbor, registry).unwrap();
    let fields = context.rules().rules()[0].fields();

    assert_eq!(fields[0].length, FieldLength::TokenLength);
    assert_eq!(fields[1].length, FieldLength::VariableBits);
    assert_eq!(
        fields[2].length,
        FieldLength::FromPreviousField {
            entry_index: 0,
            unit: LengthUnit::Bytes,
        }
    );
}

fn normal_field_with_length(
    entry_index: i128,
    field_sid: i128,
    length: ciborium::value::Value,
    direction_sid: i128,
    target: ciborium::value::Value,
    matching_sid: i128,
    cda_sid: i128,
) -> ciborium::value::Value {
    map(vec![
        (int(1), int(entry_index)),
        (int(2), int(field_sid)),
        (int(5), length),
        (int(7), int(direction_sid)),
        (int(8), int(1)),
        (int(9), target_list(vec![target])),
        (int(12), int(matching_sid)),
        (int(16), int(cda_sid)),
    ])
}

struct NormalFieldWithLengthValue {
    entry_index: i128,
    field_sid: i128,
    length: ciborium::value::Value,
    length_value: ciborium::value::Value,
    direction_sid: i128,
    target: ciborium::value::Value,
    matching_sid: i128,
    cda_sid: i128,
}

fn normal_field_with_length_value(field: NormalFieldWithLengthValue) -> ciborium::value::Value {
    map(vec![
        (int(1), int(field.entry_index)),
        (int(2), int(field.field_sid)),
        (int(5), field.length),
        (int(6), field.length_value),
        (int(7), int(field.direction_sid)),
        (int(8), int(1)),
        (int(9), target_list(vec![field.target])),
        (int(12), int(field.matching_sid)),
        (int(16), int(field.cda_sid)),
    ])
}

fn target_list(values: Vec<ciborium::value::Value>) -> ciborium::value::Value {
    array(
        values
            .into_iter()
            .enumerate()
            .map(|(index, value)| map(vec![(int(1), int(index as i128)), (int(2), value)]))
            .collect(),
    )
}

fn map(values: Vec<(ciborium::value::Value, ciborium::value::Value)>) -> ciborium::value::Value {
    ciborium::value::Value::Map(values)
}

fn array(values: Vec<ciborium::value::Value>) -> ciborium::value::Value {
    ciborium::value::Value::Array(values)
}

fn bytes(value: &[u8]) -> ciborium::value::Value {
    ciborium::value::Value::Bytes(value.to_vec())
}

fn tagged(tag: u64, value: ciborium::value::Value) -> ciborium::value::Value {
    ciborium::value::Value::Tag(tag, Box::new(value))
}

fn int(value: i128) -> ciborium::value::Value {
    ciborium::value::Value::Integer(value.try_into().unwrap())
}

fn assert_rule_id_prefix_error(
    label: &str,
    error: &SchcError,
    first_value: u64,
    first_bits: usize,
    second_value: u64,
    second_bits: usize,
) {
    assert!(
        matches!(
            &error,
            SchcError::AmbiguousRuleIdPrefix {
                first_value: actual_first_value,
                first_bits: actual_first_bits,
                second_value: actual_second_value,
                second_bits: actual_second_bits,
            } if *actual_first_value == first_value
                && *actual_first_bits == first_bits
                && *actual_second_value == second_value
                && *actual_second_bits == second_bits
        ),
        "{label}: wrong typed error: {error}"
    );
    let message = error.to_string();
    assert!(
        message.contains("ambiguous rule ID prefix"),
        "{label}: error must identify the ambiguity, got: {message}"
    );
    assert!(
        message.contains(&format!("rule ID {first_value} ({first_bits} bits)")),
        "{label}: error must name the prefix rule ID, got: {message}"
    );
    assert!(
        message.contains(&format!("rule ID {second_value} ({second_bits} bits)")),
        "{label}: error must name the other rule ID, got: {message}"
    );
}

#[test]
fn rule_id_validation_covers_json_and_cbor_prefix_cases() {
    let json_cases = [
        (
            "JSON prefix in insertion order",
            r#"{"rules":[{"rule_id":1,"rule_id_length":1,"nature":"no-compression","fields":[]},{"rule_id":2,"rule_id_length":2,"nature":"no-compression","fields":[]}] }"#,
            1,
            1,
            2,
            2,
        ),
        (
            "JSON shorter prefix reported first",
            r#"{"rules":[{"rule_id":2,"rule_id_length":2,"nature":"no-compression","fields":[]},{"rule_id":1,"rule_id_length":1,"nature":"no-compression","fields":[]}] }"#,
            1,
            1,
            2,
            2,
        ),
        (
            "JSON exact duplicate",
            r#"{"rules":[{"rule_id":5,"rule_id_length":3,"nature":"no-compression","fields":[]},{"rule_id":5,"rule_id_length":3,"nature":"no-compression","fields":[]}] }"#,
            5,
            3,
            5,
            3,
        ),
    ];
    for (label, json, first_value, first_bits, second_value, second_bits) in json_cases {
        let Err(error) = RuleContext::from_json_str(json, SidRegistry::default()) else {
            panic!("{label}: ambiguous RuleID set unexpectedly loaded");
        };
        assert_rule_id_prefix_error(
            label,
            &error,
            first_value,
            first_bits,
            second_value,
            second_bits,
        );
    }

    let accepted = r#"{"rules":[{"rule_id":2,"rule_id_length":2,"nature":"no-compression","fields":[]},{"rule_id":6,"rule_id_length":3,"nature":"no-compression","fields":[]},{"rule_id":0,"rule_id_length":1,"nature":"no-compression","fields":[]}]}
    "#;
    let context = RuleContext::from_json_str(accepted, SidRegistry::default()).unwrap();
    let ids = context
        .rules()
        .rules()
        .iter()
        .map(|rule| (rule.id().value(), rule.id().bit_len()))
        .collect::<Vec<_>>();
    assert_eq!(ids, [(2, 2), (6, 3), (0, 1)], "JSON accepted IDs changed");

    let root = map(vec![(
        int(sid_value("/ietf-schc:schc")),
        map(vec![(
            int(23),
            array(vec![
                map(vec![
                    (int(1), int(1)),
                    (int(2), int(1)),
                    (int(3), int(sid_value("nature-fragmentation"))),
                    (int(23), array(vec![])),
                ]),
                map(vec![
                    (int(1), int(2)),
                    (int(2), int(2)),
                    (int(3), int(sid_value("nature-fragmentation"))),
                    (int(23), array(vec![])),
                ]),
            ]),
        )]),
    )]);
    let mut cbor = Vec::new();
    ciborium::ser::into_writer(&root, &mut cbor).unwrap();
    let error = RuleContext::from_cbor_slice(&cbor, SidRegistry::load_path(sid_fixture()).unwrap())
        .unwrap_err();
    assert_rule_id_prefix_error("CBOR prefix collision", &error, 1, 1, 2, 2);
}

#[test]
fn json_rule_id_rejects_width_above_32_bits() {
    let json =
        r#"{"rules":[{"rule_id":0,"rule_id_length":33,"nature":"no-compression","fields":[]}] }"#;

    assert!(matches!(
        RuleContext::from_json_str(json, SidRegistry::default()),
        Err(SchcError::InvalidRule { rule_index: 0, reason })
            if reason.contains("rule_id_length 33")
    ));
}

#[test]
fn cbor_rule_id_rejects_width_above_32_bits() {
    let root = map(vec![(
        int(sid_value("/ietf-schc:schc")),
        map(vec![(
            int(23),
            array(vec![map(vec![
                (int(1), int(33)),
                (int(2), int(0)),
                (int(3), int(sid_value("nature-no-compression"))),
                (int(23), array(vec![])),
            ])]),
        )]),
    )]);
    let mut cbor = Vec::new();
    ciborium::ser::into_writer(&root, &mut cbor).unwrap();

    assert!(matches!(
        RuleContext::from_cbor_slice(
            &cbor,
            SidRegistry::load_path(sid_fixture()).unwrap()
        ),
        Err(SchcError::InvalidRule { rule_index: 0, reason })
            if reason.contains("rule_id_length 33")
    ));
}

#[test]
fn json_rule_rejects_mapping_sent_without_mapping_target() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [{
        "rule_id": 1,
        "rule_id_length": 4,
        "fields": [
          { "field": "fid-ipv6-hoplimit", "length_bits": 8, "direction": "bi", "target": "40", "mo": "ignore", "cda": "mapping-sent" }
        ]
      }]
    }
    "#;

    assert!(matches!(
        RuleContext::from_json_str(json, registry),
        Err(SchcError::InvalidRuleField { .. })
    ));
}

#[test]
fn json_rule_rejects_lsb_without_msb() {
    let registry = SidRegistry::load_path(sid_fixture()).unwrap();
    let json = r#"
    {
      "rules": [{
        "rule_id": 1,
        "rule_id_length": 4,
        "fields": [
          { "field": "fid-ipv6-hoplimit", "length_bits": 8, "direction": "bi", "target": "40", "mo": "ignore", "cda": "lsb" }
        ]
      }]
    }
    "#;

    assert!(matches!(
        RuleContext::from_json_str(json, registry),
        Err(SchcError::InvalidRuleField { .. })
    ));
}

#[test]
fn rule_field_diagnostics_preserve_context_and_names() {
    let cases = [
        (
            "mapping-sent missing mapping target",
            "fid-ipv6-hoplimit",
            8,
            "\"40\"",
            "ignore",
            "mapping-sent",
            &["mapping-sent", "mapping target"][..],
        ),
        (
            "lsb without msb",
            "fid-ipv6-hoplimit",
            8,
            "\"40\"",
            "ignore",
            "lsb",
            &["lsb", "msb"][..],
        ),
        (
            "compute for non-computable field",
            "fid-ipv6-hoplimit",
            8,
            "null",
            "ignore",
            "compute",
            &["compute", "fid-ipv6-hoplimit"][..],
        ),
        (
            "generic payload non-byte length",
            "fid-payload",
            7,
            "null",
            "ignore",
            "value-sent",
            &["fid-payload length", "whole bytes"][..],
        ),
        (
            "unknown CDA",
            "fid-ipv6-hoplimit",
            8,
            "null",
            "ignore",
            "bogus-cda",
            &["bogus-cda"][..],
        ),
        (
            "unknown matching operator",
            "fid-ipv6-hoplimit",
            8,
            "null",
            "bogus-mo",
            "value-sent",
            &["bogus-mo"][..],
        ),
    ];
    for (label, field, length, target, matching, cda, expected_fragments) in cases {
        let json = format!(
            r#"{{"rules":[{{"rule_id":1,"rule_id_length":4,"fields":[{{"field":"{field}","length_bits":{length},"direction":"bi","target":{target},"mo":"{matching}","cda":"{cda}"}}]}}]}}"#
        );
        let message =
            match RuleContext::from_json_str(&json, SidRegistry::load_path(sid_fixture()).unwrap())
            {
                Ok(_) => panic!("{label}: invalid field unexpectedly loaded"),
                Err(error) => error.to_string(),
            };
        for fragment in expected_fragments {
            assert!(
                message.contains(fragment),
                "{label}: diagnostic omitted {fragment:?}: {message}"
            );
        }
        assert!(
            message.contains("rule=0"),
            "{label}: must name rule index: {message}"
        );
        assert!(
            message.contains("entry=0"),
            "{label}: must name entry index: {message}"
        );
    }
}
