use crate::cli::{CompressArgs, DecompressArgs, RuleArgs};
use crate::context::{build_node, decode_hex, encode_hex, load_context};
use schc_core::rule::LengthUnit;
use schc_core::tree::{Branch, DecisionTree, Node};
use schc_core::{
    Cda, Compressor, DirectionSelector, FieldLength, FieldRef, MatchingOperator, Rule, TargetValue,
};
use std::error::Error;

pub(crate) fn validate(args: &RuleArgs) -> Result<(), Box<dyn Error>> {
    let context = load_context(args)?;
    println!("valid rules={}", context.rules().rules().len());
    Ok(())
}

pub(crate) fn inspect(args: &RuleArgs) -> Result<(), Box<dyn Error>> {
    let context = load_context(args)?;
    let compressor = Compressor::new(context)?;
    let rules = compressor.context().rules().rules();
    let tree = render_decision_tree(compressor.tree(), rules)?;
    print!("rules={}\n{tree}", rules.len());
    Ok(())
}

#[derive(Debug)]
struct InspectTreeError(String);

impl std::fmt::Display for InspectTreeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for InspectTreeError {}

fn render_decision_tree(tree: &DecisionTree, rules: &[Rule]) -> Result<String, InspectTreeError> {
    let mut output = format!(
        "nodes={} branches={}\nroot\n",
        tree.nodes().len(),
        tree.branch_count()
    );
    let mut path = Vec::new();
    render_node(&mut output, tree, rules, 0, "", &mut path)?;
    Ok(output)
}

fn render_node(
    output: &mut String,
    tree: &DecisionTree,
    rules: &[Rule],
    node_index: usize,
    prefix: &str,
    path: &mut Vec<usize>,
) -> Result<(), InspectTreeError> {
    if path.contains(&node_index) {
        return Err(InspectTreeError(format!(
            "decision tree contains a cycle at node {node_index}"
        )));
    }
    let node = tree.nodes().get(node_index).ok_or_else(|| {
        InspectTreeError(format!(
            "decision tree branch points to missing node {node_index}"
        ))
    })?;
    let leaf = resolve_rule_leaf(node, rules)?;
    let child_count = usize::from(leaf.is_some()) + node.branches.len();
    let mut child_index = 0;

    path.push(node_index);
    if let Some(rule) = leaf {
        let content = format_rule_leaf(rule);
        append_tree_line(output, prefix, child_index + 1 == child_count, &content);
        child_index += 1;
    }
    for branch in &node.branches {
        let is_last = child_index + 1 == child_count;
        let content = format_branch_entry(branch);
        append_tree_line(output, prefix, is_last, &content);
        let child_prefix = format!("{prefix}{}", tree_continuation(is_last));
        render_node(output, tree, rules, branch.next, &child_prefix, path)?;
        child_index += 1;
    }
    path.pop();
    Ok(())
}

fn resolve_rule_leaf<'a>(
    node: &Node,
    rules: &'a [Rule],
) -> Result<Option<&'a Rule>, InspectTreeError> {
    match (node.rule_id, node.rule_order) {
        (None, None) => Ok(None),
        (Some(rule_id), Some(rule_order)) => {
            let rule = rules.get(rule_order).ok_or_else(|| {
                InspectTreeError(format!(
                    "decision tree leaf references missing source rule {rule_order}"
                ))
            })?;
            if rule.id() != rule_id {
                return Err(InspectTreeError(format!(
                    "decision tree leaf rule mismatch at source rule {rule_order}"
                )));
            }
            Ok(Some(rule))
        }
        _ => Err(InspectTreeError(
            "decision tree leaf has only one rule identity".to_owned(),
        )),
    }
}

fn append_tree_line(output: &mut String, prefix: &str, is_last: bool, content: &str) {
    output.push_str(prefix);
    output.push_str(if is_last { "└── " } else { "├── " });
    output.push_str(content);
    output.push('\n');
}

const fn tree_continuation(is_last: bool) -> &'static str {
    if is_last {
        "    "
    } else {
        "│   "
    }
}

fn format_rule_leaf(rule: &Rule) -> String {
    let id = rule.id();
    format!(
        "rule={}/{} nature={} entries={}",
        id.value(),
        id.bit_len(),
        rule.nature().as_str(),
        rule.fields().len()
    )
}

fn format_branch_entry(branch: &Branch) -> String {
    let details = FieldDetails {
        entry_index: branch.parse.entry_index,
        field: &branch.parse.field,
        length: &branch.parse.length,
        field_position: branch.parse.field_position,
        direction: branch.direction,
        target: &branch.target,
        matching: branch.matching,
        action: branch.action,
    };
    format_field_details(&details)
}

struct FieldDetails<'a> {
    entry_index: usize,
    field: &'a FieldRef,
    length: &'a FieldLength,
    field_position: usize,
    direction: DirectionSelector,
    target: &'a TargetValue,
    matching: MatchingOperator,
    action: Cda,
}

fn format_field_details(details: &FieldDetails<'_>) -> String {
    format!(
        "entry={} field={} length={} position={} direction={} target={} match={} cda={}",
        details.entry_index,
        format_field_ref(details.field),
        format_field_length(details.length),
        details.field_position,
        format_direction(details.direction),
        format_target_value(details.target),
        format_matching_operator(details.matching),
        format_cda(details.action),
    )
}

fn format_field_ref(field: &FieldRef) -> String {
    match field {
        FieldRef::Ipv6(name) => format!("ipv6:{name}"),
        FieldRef::Udp(name) => format!("udp:{name}"),
        FieldRef::Coap(name) => format!("coap:{name}"),
        FieldRef::Icmpv6(name) => format!("icmpv6:{name}"),
        FieldRef::CoapOption { number } => format!("coap-option:{number}"),
        FieldRef::Unused => "unused".to_owned(),
        FieldRef::Payload => "payload".to_owned(),
        FieldRef::SyntheticCoapMarker => "synthetic:coap-marker".to_owned(),
        FieldRef::UnknownSid(sid) => format!("unknown-sid:{sid}"),
    }
}

fn format_field_length(length: &FieldLength) -> String {
    match length {
        FieldLength::FixedBits(bits) => format!("{bits}b"),
        FieldLength::VariableBytes => "variable-bytes".to_owned(),
        FieldLength::VariableBits => "variable-bits".to_owned(),
        FieldLength::Remaining => "remaining".to_owned(),
        FieldLength::TokenLength => "token-length".to_owned(),
        FieldLength::FromPreviousField { entry_index, unit } => {
            format!("previous-field:{entry_index}/{}", format_length_unit(*unit))
        }
        FieldLength::FunctionSid(sid) => format!("function-sid:{sid}"),
    }
}

const fn format_length_unit(unit: LengthUnit) -> &'static str {
    match unit {
        LengthUnit::Bytes => "bytes",
        LengthUnit::Bits => "bits",
    }
}

const fn format_direction(direction: DirectionSelector) -> &'static str {
    match direction {
        DirectionSelector::Bidirectional => "bi",
        DirectionSelector::Up => "up",
        DirectionSelector::Down => "down",
    }
}

fn format_target_value(target: &TargetValue) -> String {
    match target {
        TargetValue::None => "none".to_owned(),
        TargetValue::Bytes(bytes) => format!("0x{}", encode_hex(bytes)),
        TargetValue::Mapping(values) => {
            let values = values
                .iter()
                .map(|value| format!("0x{}", encode_hex(value)))
                .collect::<Vec<_>>()
                .join(",");
            format!("mapping=[{values}]")
        }
    }
}

fn format_matching_operator(matching: MatchingOperator) -> String {
    match matching {
        MatchingOperator::Equal => "equal".to_owned(),
        MatchingOperator::Ignore => "ignore".to_owned(),
        MatchingOperator::Msb(width) => format!("msb:{width}"),
        MatchingOperator::MatchMapping => "mapping".to_owned(),
    }
}

const fn format_cda(action: Cda) -> &'static str {
    match action {
        Cda::NotSent => "not-sent",
        Cda::ValueSent => "value-sent",
        Cda::MappingSent => "mapping-sent",
        Cda::Lsb => "lsb",
        Cda::Compute => "compute",
        Cda::DeviceIid => "device-iid",
        Cda::AppIid => "application-iid",
    }
}

pub(crate) fn compress(args: &CompressArgs) -> Result<(), Box<dyn Error>> {
    let context = load_context(&args.rules)?;
    let node = build_node(&args.profile, context, args.position.node_role())?;
    let packet = decode_hex(&args.packet_hex, "packet-hex")?;
    let result = node.outbound(&packet)?;
    print_rule(result.rule_id());
    println!("bits={}", result.frame().bit_len());
    println!("schc={}", encode_hex(result.frame().bytes()));
    Ok(())
}

pub(crate) fn decompress(args: &DecompressArgs) -> Result<(), Box<dyn Error>> {
    let context = load_context(&args.rules)?;
    let node = build_node(&args.profile, context, args.position.node_role())?;
    let frame = decode_hex(&args.frame_hex, "frame-hex")?;
    let result = node.inbound(&frame)?;
    print_rule(result.rule_id());
    println!("packet={}", encode_hex(result.packet()));
    Ok(())
}

fn print_rule(id: schc_core::RuleId) {
    println!("rule={}/{}", id.value(), id.bit_len());
}

#[cfg(test)]
mod tests {
    use super::*;
    use schc_core::rule::FieldRule;

    #[test]
    fn field_formatter_uses_explicit_families_and_lowercase_hex() {
        assert_eq!(
            format_field_ref(&FieldRef::Ipv6("fid-ipv6-version")),
            "ipv6:fid-ipv6-version"
        );
        assert_eq!(
            format_field_ref(&FieldRef::Udp("fid-udp-src-port")),
            "udp:fid-udp-src-port"
        );
        assert_eq!(
            format_field_ref(&FieldRef::Coap("fid-coap-code")),
            "coap:fid-coap-code"
        );
        assert_eq!(
            format_field_ref(&FieldRef::Icmpv6("fid-icmpv6-type")),
            "icmpv6:fid-icmpv6-type"
        );
        assert_eq!(
            format_field_ref(&FieldRef::CoapOption { number: 12 }),
            "coap-option:12"
        );
        assert_eq!(format_field_ref(&FieldRef::Unused), "unused");
        assert_eq!(format_field_ref(&FieldRef::Payload), "payload");
        assert_eq!(
            format_field_ref(&FieldRef::SyntheticCoapMarker),
            "synthetic:coap-marker"
        );
        assert_eq!(
            format_field_ref(&FieldRef::UnknownSid(1234)),
            "unknown-sid:1234"
        );
        assert_eq!(
            format_target_value(&TargetValue::Bytes(vec![0xab, 0x01])),
            "0xab01"
        );
        assert_eq!(
            format_target_value(&TargetValue::Mapping(vec![vec![0xab], vec![0x01, 0xcd]])),
            "mapping=[0xab,0x01cd]"
        );
    }

    #[test]
    fn field_formatter_preserves_length_and_matching_details() {
        assert_eq!(format_field_length(&FieldLength::FixedBits(4)), "4b");
        assert_eq!(
            format_field_length(&FieldLength::VariableBytes),
            "variable-bytes"
        );
        assert_eq!(
            format_field_length(&FieldLength::VariableBits),
            "variable-bits"
        );
        assert_eq!(
            format_field_length(&FieldLength::TokenLength),
            "token-length"
        );
        assert_eq!(
            format_field_length(&FieldLength::FromPreviousField {
                entry_index: 7,
                unit: LengthUnit::Bits,
            }),
            "previous-field:7/bits"
        );
        assert_eq!(
            format_field_length(&FieldLength::FunctionSid(55)),
            "function-sid:55"
        );
        assert_eq!(format_matching_operator(MatchingOperator::Equal), "equal");
        assert_eq!(format_matching_operator(MatchingOperator::Ignore), "ignore");
        assert_eq!(
            format_matching_operator(MatchingOperator::Msb(13)),
            "msb:13"
        );
        assert_eq!(
            format_matching_operator(MatchingOperator::MatchMapping),
            "mapping"
        );
        assert_eq!(format_direction(DirectionSelector::Bidirectional), "bi");
        assert_eq!(format_direction(DirectionSelector::Up), "up");
        assert_eq!(format_direction(DirectionSelector::Down), "down");
        assert_eq!(format_cda(Cda::NotSent), "not-sent");
        assert_eq!(format_cda(Cda::ValueSent), "value-sent");
        assert_eq!(format_cda(Cda::MappingSent), "mapping-sent");
        assert_eq!(format_cda(Cda::Lsb), "lsb");
        assert_eq!(format_cda(Cda::Compute), "compute");
        assert_eq!(format_cda(Cda::DeviceIid), "device-iid");
        assert_eq!(format_cda(Cda::AppIid), "application-iid");
    }

    #[test]
    fn decision_tree_renderer_merges_common_prefixes_and_nests_divergence() {
        use schc_core::tree::ParseStep;
        use schc_core::RuleId;

        let field = |field, target, entry_index, length| FieldRule {
            field,
            length,
            field_position: 1,
            direction: DirectionSelector::Bidirectional,
            target: TargetValue::Bytes(target),
            matching: MatchingOperator::Equal,
            action: Cda::NotSent,
            entry_index,
        };
        let branch = |field, target, entry_index, length, next| Branch {
            parse: ParseStep {
                field,
                length,
                field_position: 1,
                entry_index,
            },
            direction: DirectionSelector::Bidirectional,
            target: TargetValue::Bytes(target),
            matching: MatchingOperator::Equal,
            action: Cda::NotSent,
            next,
        };
        let version = FieldRef::Ipv6("fid-ipv6-version");
        let next_header = FieldRef::Ipv6("fid-ipv6-nextheader");
        let rules = vec![
            Rule::new(
                RuleId::new(16, 8),
                vec![
                    field(version.clone(), vec![0x06], 0, FieldLength::FixedBits(4)),
                    field(
                        next_header.clone(),
                        vec![0x11],
                        1,
                        FieldLength::FixedBits(8),
                    ),
                ],
            ),
            Rule::new(
                RuleId::new(17, 8),
                vec![
                    field(version.clone(), vec![0x06], 0, FieldLength::FixedBits(4)),
                    field(
                        next_header.clone(),
                        vec![0x3a],
                        1,
                        FieldLength::FixedBits(8),
                    ),
                ],
            ),
        ];
        let tree = DecisionTree::new(vec![
            Node {
                rule_id: None,
                rule_order: None,
                branches: vec![branch(
                    version.clone(),
                    vec![0x06],
                    0,
                    FieldLength::FixedBits(4),
                    1,
                )],
            },
            Node {
                rule_id: None,
                rule_order: None,
                branches: vec![
                    branch(
                        next_header.clone(),
                        vec![0x11],
                        1,
                        FieldLength::FixedBits(8),
                        2,
                    ),
                    branch(next_header, vec![0x3a], 1, FieldLength::FixedBits(8), 3),
                ],
            },
            Node {
                rule_id: Some(rules[0].id()),
                rule_order: Some(0),
                branches: Vec::new(),
            },
            Node {
                rule_id: Some(rules[1].id()),
                rule_order: Some(1),
                branches: Vec::new(),
            },
        ]);

        let output = render_decision_tree(&tree, &rules).expect("synthetic tree is valid");
        assert_eq!(output.matches("field=ipv6:fid-ipv6-version").count(), 1);
        assert_eq!(output.matches("rule=").count(), 2);
        assert!(output.contains("target=0x11"));
        assert!(output.contains("target=0x3a"));
        assert!(output.contains("└── rule=16/8 nature=compression entries=2"));
        assert!(output.contains("└── rule=17/8 nature=compression entries=2"));
        assert!(output.find("target=0x06").unwrap() < output.find("target=0x11").unwrap());
        assert!(output.find("target=0x11").unwrap() < output.find("rule=16/8").unwrap());
        assert!(output.find("target=0x3a").unwrap() < output.find("rule=17/8").unwrap());
    }
}
