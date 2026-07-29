use super::*;
use schc_core::{RuleContext, SchcError, SidRegistry};

fn fixture(name: &str) -> String {
    format!("{}/../../fixtures/core/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn context() -> RuleContext {
    let sid = SidRegistry::load_path(fixture("ietf-schc@2026-05-07.sid")).unwrap();
    let sor = std::fs::read(fixture("core.sor")).unwrap();
    RuleContext::from_cbor_slice(&sor, sid).unwrap()
}

fn corpus_vector(name: &str) -> serde_json::Value {
    let corpus: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(fixture("vectors.json")).unwrap()).unwrap();
    corpus["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vector| vector["name"] == name)
        .unwrap()
        .clone()
}

fn frame_vector(name: &str) -> (Vec<u8>, usize) {
    let vector = corpus_vector(name);
    (
        hex::decode(vector["compressed_hex"].as_str().unwrap()).unwrap(),
        usize::try_from(vector["bit_len"].as_u64().unwrap()).unwrap(),
    )
}

#[test]
fn device_id_only_rejects_empty_values() {
    assert_eq!(DeviceId::new("").unwrap_err(), DeviceIdError::Empty);
    assert_eq!(
        DeviceId::new("prototype-device").unwrap().as_str(),
        "prototype-device"
    );
}

#[test]
fn frame_validates_shape_and_padding() {
    assert!(matches!(
        SchcFrame::new(vec![0x80], 0),
        Err(FrameError::ZeroBitLength)
    ));
    assert!(matches!(
        SchcFrame::new(vec![0x80], 9),
        Err(FrameError::NonCanonicalStorageLength { .. })
    ));
    assert!(matches!(
        SchcFrame::new(vec![0x81], 7),
        Err(FrameError::NonZeroPadding { .. })
    ));
    let frame = SchcFrame::new(vec![0x80], 1).unwrap();
    assert_eq!(frame.bytes(), &[0x80]);
    assert_eq!(frame.bit_len(), 1);
}

#[test]
fn profile_validates_exact_iid_width_and_redacts_debug() {
    assert!(matches!(
        DeviceProfile::from_bytes(Some(&[1, 2][..]), None),
        Err(ProfileError::WrongWidth {
            iid: IidKind::Device,
            actual_bytes: 2
        })
    ));
    let profile = DeviceProfile::new(Some([0xAA; 8]), None);
    let debug = format!("{profile:?}");
    assert!(!debug.contains("aa"));
}

#[test]
fn runtime_rejects_missing_profile_values_as_core_errors() {
    let device = DeviceId::new("prototype-device").unwrap();
    let runtime = Runtime::new(device.clone(), context(), DeviceProfile::default()).unwrap();
    let (bytes, bit_len) = frame_vector("udp-external-iid-reconstruction");
    let frame = SchcFrame::new(bytes, bit_len).unwrap();
    let error = runtime
        .decode_detailed(&device, Endpoint::Core, PacketFlow::Uplink, &frame)
        .unwrap_err();
    assert!(matches!(
        error,
        RuntimeError::Core(SchcError::InvalidResidue(_))
    ));
}

#[test]
fn runtime_rejects_wrong_device_and_invalid_paths() {
    let device = DeviceId::new("prototype-device").unwrap();
    let other = DeviceId::new("other-device").unwrap();
    let runtime = Runtime::new(device.clone(), context(), DeviceProfile::default()).unwrap();
    assert!(matches!(
        runtime.encode_detailed(&other, Endpoint::Device, PacketFlow::Uplink, &[]),
        Err(RuntimeError::WrongDevice)
    ));
    assert!(matches!(
        runtime.encode_detailed(&device, Endpoint::Core, PacketFlow::Uplink, &[]),
        Err(RuntimeError::InvalidPath {
            operation: Operation::Encode,
            ..
        })
    ));
    let frame = SchcFrame::new(vec![0x18], 8).unwrap();
    assert!(matches!(
        runtime.decode_detailed(&device, Endpoint::Core, PacketFlow::Downlink, &frame),
        Err(RuntimeError::InvalidPath {
            operation: Operation::Decode,
            ..
        })
    ));
}

#[test]
fn fragmentation_is_a_typed_runtime_error() {
    let context = RuleContext::from_json_str(
        r#"{"rules":[{"rule_id":1,"rule_id_length":1,"nature":"fragmentation","fields":[]}]}"#,
        SidRegistry::default(),
    )
    .unwrap();
    let device = DeviceId::new("prototype-device").unwrap();
    let runtime = Runtime::new(device.clone(), context, DeviceProfile::default()).unwrap();
    let packet = hex::decode(
        corpus_vector("udp-sent-checksum")["packet_hex"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let encode_error = runtime
        .encode_detailed(&device, Endpoint::Device, PacketFlow::Uplink, &packet)
        .unwrap_err();
    assert!(matches!(
        encode_error,
        RuntimeError::UnsupportedFragmentation(SchcError::UnsupportedRuleNature {
            nature: "fragmentation"
        })
    ));

    let frame = SchcFrame::new(vec![0x80], 1).unwrap();
    let decode_error = runtime
        .decode_detailed(&device, Endpoint::Core, PacketFlow::Uplink, &frame)
        .unwrap_err();
    assert!(matches!(
        decode_error,
        RuntimeError::UnsupportedFragmentation(SchcError::UnsupportedRuleNature {
            nature: "fragmentation"
        })
    ));
}

#[test]
fn ordinary_core_errors_keep_their_typed_source() {
    let device = DeviceId::new("prototype-device").unwrap();
    let runtime = Runtime::new(device.clone(), context(), DeviceProfile::default()).unwrap();
    let frame = SchcFrame::new(vec![0xFF], 8).unwrap();
    let error = runtime
        .decode_detailed(&device, Endpoint::Core, PacketFlow::Uplink, &frame)
        .unwrap_err();
    assert!(matches!(
        error,
        RuntimeError::Core(SchcError::NoMatchingRule)
    ));
}
