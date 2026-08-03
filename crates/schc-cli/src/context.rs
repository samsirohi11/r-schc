use crate::cli::{ProfileArgs, RuleArgs};
use schc_core::{RuleContext, SidRegistry};
use schc_runtime::{DeviceId, DeviceProfile, Node, NodeRole, Runtime};
use std::error::Error;

pub(crate) fn load_context(args: &RuleArgs) -> Result<RuleContext, Box<dyn Error>> {
    let sid = SidRegistry::load_path(&args.sid)?;
    let sor = std::fs::read(&args.sor)?;
    Ok(RuleContext::from_cbor_slice(&sor, sid)?)
}

pub(crate) fn build_node(
    args: &ProfileArgs,
    context: RuleContext,
    role: NodeRole,
) -> Result<Node, Box<dyn Error>> {
    let device_id = DeviceId::new(args.device_id.clone())?;
    let runtime = Runtime::new(device_id, context, profile(args))?;
    Ok(Node::new(runtime, role))
}

fn profile(args: &ProfileArgs) -> DeviceProfile {
    DeviceProfile::new(
        args.device_iid.map(|iid| iid.0),
        args.application_iid.map(|iid| iid.0),
    )
}

pub(crate) fn decode_hex(value: &str, name: &str) -> Result<Vec<u8>, HexError> {
    if value.is_empty() {
        return Err(HexError::Empty {
            name: name.to_owned(),
        });
    }
    if !value.is_ascii() {
        return Err(HexError::NonAscii {
            name: name.to_owned(),
        });
    }
    if !value.len().is_multiple_of(2) {
        return Err(HexError::OddLength {
            name: name.to_owned(),
            length: value.len(),
        });
    }
    hex::decode(value).map_err(|source| HexError::Invalid {
        name: name.to_owned(),
        source,
    })
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum HexError {
    #[error("{name} must not be empty")]
    Empty { name: String },
    #[error("{name} must contain only ASCII hexadecimal characters")]
    NonAscii { name: String },
    #[error("{name} must contain an even number of hexadecimal characters, got {length}")]
    OddLength { name: String, length: usize },
    #[error("{name} contains invalid hexadecimal text: {source}")]
    Invalid {
        name: String,
        #[source]
        source: hex::FromHexError,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_hex_parser_normalizes_case_and_rejects_invalid_input() {
        assert_eq!(decode_hex("aBcD", "packet-hex").unwrap(), [0xab, 0xcd]);
        assert!(decode_hex("", "packet-hex").is_err());
        assert!(decode_hex("abc", "packet-hex").is_err());
        assert!(decode_hex("abxz", "packet-hex").is_err());
        assert!(decode_hex("abé1", "packet-hex").is_err());
        assert_eq!(encode_hex(&[0xab, 0xcd]), "abcd");
    }
}
