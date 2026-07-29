use crate::cli::{CompressArgs, DecompressArgs, RuleArgs};
use crate::context::{build_node, decode_hex, encode_hex, load_context};
use std::error::Error;

pub(crate) fn validate(args: &RuleArgs) -> Result<(), Box<dyn Error>> {
    let context = load_context(args)?;
    println!("valid rules={}", context.rules().rules().len());
    Ok(())
}

pub(crate) fn inspect(args: &RuleArgs) -> Result<(), Box<dyn Error>> {
    let context = load_context(args)?;
    println!("rules={}", context.rules().rules().len());
    for rule in context.rules().rules() {
        let id = rule.id();
        println!(
            "rule={}/{} nature={} entries={}",
            id.value(),
            id.bit_len(),
            rule.nature().as_str(),
            rule.fields().len()
        );
    }
    Ok(())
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
