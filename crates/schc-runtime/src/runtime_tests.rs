use super::*;
use schc_core::packet::{Ipv6UdpPacket, PacketMetadata};
use schc_core::{RuleContext, SchcError, SidRegistry};
use std::net::Ipv6Addr;

fn fixture(name: &str) -> String {
    format!("{}/../../fixtures/core/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn context() -> RuleContext {
    let sid = SidRegistry::load_path(fixture("ietf-schc@2026-09-22.sid")).unwrap();
    let sor = std::fs::read(fixture("core.sor")).unwrap();
    RuleContext::from_cbor_slice(&sor, sid).unwrap()
}

fn core_address(iid: u8) -> Ipv6Addr {
    match iid {
        1 => "2001:db8::1".parse().unwrap(),
        2 => "2001:db8::2".parse().unwrap(),
        _ => unreachable!("core packets use the device and application IIDs"),
    }
}

fn udp_packet(
    source_iid: u8,
    destination_iid: u8,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    Ipv6UdpPacket::new(
        PacketMetadata::new(
            core_address(source_iid),
            core_address(destination_iid),
            source_port,
            destination_port,
            0,
            0,
            64,
        ),
        payload,
    )
    .unwrap()
    .to_vec()
}

fn ordinary_packet() -> Vec<u8> {
    udp_packet(1, 2, 5683, 5683, b"unread")
}

fn external_iid_packet() -> Vec<u8> {
    udp_packet(1, 2, 5686, 5683, b"external")
}

fn no_compression_packet() -> Vec<u8> {
    let payload = b"raw!";
    let source = core_address(1);
    let destination = core_address(2);
    let mut packet = Vec::with_capacity(40 + payload.len());
    packet.extend_from_slice(&[0x60, 0, 0, 0]);
    packet.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    packet.extend_from_slice(&[59, 64]);
    packet.extend_from_slice(&source.octets());
    packet.extend_from_slice(&destination.octets());
    packet.extend_from_slice(payload);
    packet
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
    let packet = external_iid_packet();
    let profile = DeviceProfile::new(Some(iid(1)), Some(iid(2)));
    let configured = Runtime::new(device.clone(), context(), profile).unwrap();
    let encoded = configured
        .encode_detailed(&device, Endpoint::Device, PacketFlow::Uplink, &packet)
        .unwrap();
    assert_eq!(encoded.rule_id().value(), 24);
    let decoded = configured
        .decode_detailed(&device, Endpoint::Core, PacketFlow::Uplink, encoded.frame())
        .unwrap();
    assert_eq!(decoded.packet(), packet);

    let missing_profile =
        Runtime::new(device.clone(), context(), DeviceProfile::default()).unwrap();
    let error = missing_profile
        .decode_detailed(&device, Endpoint::Core, PacketFlow::Uplink, encoded.frame())
        .unwrap_err();
    assert!(matches!(
        error,
        RuntimeError::Core(SchcError::InvalidResidue(_))
    ));
}

#[test]
fn runtime_allows_ordinary_selected_rule_without_external_profile() {
    let device = DeviceId::new("prototype-device").unwrap();
    let runtime = Runtime::new(device.clone(), context(), DeviceProfile::default()).unwrap();
    let packet = ordinary_packet();

    let encoded = runtime
        .encode_detailed(&device, Endpoint::Device, PacketFlow::Uplink, &packet)
        .unwrap();

    assert_eq!(encoded.rule_id().value(), 17);
}

#[test]
fn runtime_rejects_missing_profile_values_for_selected_external_rule() {
    let device = DeviceId::new("prototype-device").unwrap();
    let runtime = Runtime::new(device.clone(), context(), DeviceProfile::default()).unwrap();
    let packet = external_iid_packet();

    let error = runtime
        .encode_detailed(&device, Endpoint::Device, PacketFlow::Uplink, &packet)
        .unwrap_err();

    assert!(matches!(
        error,
        RuntimeError::Core(SchcError::InvalidResidue(reason))
            if reason == "device IID profile value is missing"
    ));
}

#[test]
fn runtime_rejects_external_iid_profile_mismatches_on_encode() {
    let device = DeviceId::new("prototype-device").unwrap();
    let packet = external_iid_packet();
    let cases = [
        (
            "device IID",
            [0, 0, 0, 0, 0, 0, 0, 9],
            [0, 0, 0, 0, 0, 0, 0, 2],
            "device IID",
        ),
        (
            "application IID",
            [0, 0, 0, 0, 0, 0, 0, 1],
            [0, 0, 0, 0, 0, 0, 0, 10],
            "application IID",
        ),
    ];

    for (label, device_iid, application_iid, expected_name) in cases {
        let runtime = Runtime::new(
            device.clone(),
            context(),
            DeviceProfile::new(Some(device_iid), Some(application_iid)),
        )
        .unwrap();
        let error = runtime
            .encode_detailed(&device, Endpoint::Device, PacketFlow::Uplink, &packet)
            .unwrap_err();
        assert!(
            matches!(
                error,
                RuntimeError::Core(SchcError::InvalidResidue(ref reason))
                    if reason.contains(expected_name)
            ),
            "{label}: unexpected error: {error:?}"
        );
    }
}

#[test]
fn runtime_allows_no_compression_without_external_profile() {
    let device = DeviceId::new("prototype-device").unwrap();
    let runtime = Runtime::new(device.clone(), context(), DeviceProfile::default()).unwrap();
    let packet = no_compression_packet();

    let encoded = runtime
        .encode_detailed(&device, Endpoint::Device, PacketFlow::Uplink, &packet)
        .unwrap();

    assert_eq!(encoded.rule_id().value(), 25);
}

#[test]
fn outer_external_iids_match_in_uplink_and_downlink() {
    let device = DeviceId::new("prototype-device").unwrap();
    let profile = DeviceProfile::new(Some(iid(1)), Some(iid(2)));
    for (flow, encode_endpoint, decode_endpoint, packet) in [
        (
            PacketFlow::Uplink,
            Endpoint::Device,
            Endpoint::Core,
            outer_external_packet(false),
        ),
        (
            PacketFlow::Downlink,
            Endpoint::Core,
            Endpoint::Device,
            outer_external_packet(true),
        ),
    ] {
        let runtime =
            Runtime::new(device.clone(), outer_external_context(), profile.clone()).unwrap();
        let encoded = runtime
            .encode_detailed(&device, encode_endpoint, flow, &packet)
            .unwrap();
        let decoded = runtime
            .decode_detailed(&device, decode_endpoint, flow, encoded.frame())
            .unwrap();
        assert_eq!(decoded.packet(), packet.as_slice());
    }
}

#[test]
fn outer_external_iid_mismatches_fail_independently() {
    let device = DeviceId::new("prototype-device").unwrap();
    let packet = outer_external_packet(false);
    for (profile, expected) in [
        (DeviceProfile::new(Some(iid(9)), Some(iid(2))), "device IID"),
        (
            DeviceProfile::new(Some(iid(1)), Some(iid(9))),
            "application IID",
        ),
    ] {
        let runtime = Runtime::new(device.clone(), outer_external_context(), profile).unwrap();
        let error = runtime
            .encode_detailed(&device, Endpoint::Device, PacketFlow::Uplink, &packet)
            .unwrap_err();
        assert!(matches!(
            error,
            RuntimeError::Core(SchcError::InvalidResidue(reason))
                if reason.contains(expected)
        ));
    }
}

#[test]
fn embedded_external_iids_use_inner_values_and_reversed_direction() {
    let device = DeviceId::new("prototype-device").unwrap();
    let packet = embedded_external_packet();
    let runtime = Runtime::new(
        device.clone(),
        embedded_external_context(),
        DeviceProfile::new(Some(iid(3)), Some(iid(4))),
    )
    .unwrap();

    let encoded = runtime
        .encode_detailed(&device, Endpoint::Core, PacketFlow::Downlink, &packet)
        .unwrap();
    let decoded = runtime
        .decode_detailed(
            &device,
            Endpoint::Device,
            PacketFlow::Downlink,
            encoded.frame(),
        )
        .unwrap();

    assert_eq!(decoded.packet(), packet.as_slice());
}

#[test]
fn embedded_external_iid_mismatch_is_rejected_before_rewriting() {
    let device = DeviceId::new("prototype-device").unwrap();
    let runtime = Runtime::new(
        device.clone(),
        embedded_external_context(),
        DeviceProfile::new(Some(iid(1)), Some(iid(2))),
    )
    .unwrap();
    let error = runtime
        .encode_detailed(
            &device,
            Endpoint::Core,
            PacketFlow::Downlink,
            &embedded_external_packet(),
        )
        .unwrap_err();

    assert!(matches!(
        error,
        RuntimeError::Core(SchcError::InvalidResidue(reason))
            if reason.contains("Embedded") && reason.contains("device IID")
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
    let packet = ordinary_packet();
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

fn iid(value: u8) -> [u8; 8] {
    [0, 0, 0, 0, 0, 0, 0, value]
}

fn external_field(field: &str, bits: usize, target: &str, matching: &str, cda: &str) -> String {
    format!(
        r#"{{"field":"{field}","length_bits":{bits},"direction":"bi","target":{target},"mo":"{matching}","cda":"{cda}"}}"#
    )
}

fn outer_external_context() -> RuleContext {
    let fields = [
        external_field("fid-ipv6-version", 4, "\"06\"", "equal", "not-sent"),
        external_field("fid-ipv6-trafficclass", 8, "\"00\"", "equal", "not-sent"),
        external_field("fid-ipv6-flowlabel", 20, "\"000000\"", "equal", "not-sent"),
        external_field("fid-ipv6-payload-length", 16, "null", "ignore", "compute"),
        external_field("fid-ipv6-nextheader", 8, "\"11\"", "equal", "not-sent"),
        external_field("fid-ipv6-hoplimit", 8, "\"40\"", "equal", "not-sent"),
        external_field(
            "fid-ipv6-devprefix",
            64,
            "\"20010db800000000\"",
            "equal",
            "not-sent",
        ),
        external_field(
            "fid-ipv6-deviid",
            64,
            "\"0000000000000001\"",
            "equal",
            "deviid",
        ),
        external_field(
            "fid-ipv6-appprefix",
            64,
            "\"20010db800000000\"",
            "equal",
            "not-sent",
        ),
        external_field(
            "fid-ipv6-appiid",
            64,
            "\"0000000000000002\"",
            "equal",
            "appiid",
        ),
        external_field("fid-udp-dev-port", 16, "\"1633\"", "equal", "not-sent"),
        external_field("fid-udp-app-port", 16, "\"1633\"", "equal", "not-sent"),
        external_field("fid-udp-length", 16, "null", "ignore", "compute"),
        external_field("fid-udp-checksum", 16, "null", "ignore", "compute"),
    ]
    .join(",");
    let json = format!(r#"{{"rules":[{{"rule_id":12,"rule_id_length":4,"fields":[{fields}]}}]}}"#);
    let sid = SidRegistry::load_path(fixture("ietf-schc@2026-09-22.sid")).unwrap();
    RuleContext::from_json_str(&json, sid).unwrap()
}

fn outer_external_packet(downlink: bool) -> Vec<u8> {
    let (source, destination) = if downlink {
        ("0000000000000002", "0000000000000001")
    } else {
        ("0000000000000001", "0000000000000002")
    };
    hex::decode(format!(
        "600000000008114020010db800000000{source}20010db800000000{destination}1633163300087803"
    ))
    .unwrap()
}

fn embedded_external_context() -> RuleContext {
    let fields = [
        external_field("fid-ipv6-version", 4, "\"06\"", "equal", "not-sent"),
        external_field("fid-ipv6-trafficclass", 8, "\"00\"", "equal", "not-sent"),
        external_field("fid-ipv6-flowlabel", 20, "\"000000\"", "equal", "not-sent"),
        external_field("fid-ipv6-payload-length", 16, "null", "ignore", "compute"),
        external_field("fid-ipv6-nextheader", 8, "\"3a\"", "equal", "not-sent"),
        external_field("fid-ipv6-hoplimit", 8, "\"ff\"", "equal", "not-sent"),
        external_field(
            "fid-ipv6-devprefix",
            64,
            "\"20010db800000000\"",
            "equal",
            "not-sent",
        ),
        external_field(
            "fid-ipv6-deviid",
            64,
            "\"0000000000000001\"",
            "equal",
            "not-sent",
        ),
        external_field(
            "fid-ipv6-appprefix",
            64,
            "\"20010db800000000\"",
            "equal",
            "not-sent",
        ),
        external_field(
            "fid-ipv6-appiid",
            64,
            "\"0000000000000002\"",
            "equal",
            "not-sent",
        ),
        external_field("fid-icmpv6-type", 8, "\"01\"", "equal", "not-sent"),
        external_field("fid-icmpv6-code", 8, "\"04\"", "equal", "not-sent"),
        external_field("fid-icmpv6-checksum", 16, "null", "ignore", "compute"),
        external_field("fid-unused", 32, "\"00000000\"", "equal", "not-sent"),
        external_field("fid-ipv6-version", 4, "\"06\"", "equal", "not-sent"),
        external_field("fid-ipv6-trafficclass", 8, "\"00\"", "equal", "not-sent"),
        external_field("fid-ipv6-flowlabel", 20, "\"000000\"", "equal", "not-sent"),
        external_field("fid-ipv6-payload-length", 16, "null", "ignore", "compute"),
        external_field("fid-ipv6-nextheader", 8, "\"11\"", "equal", "not-sent"),
        external_field("fid-ipv6-hoplimit", 8, "\"ff\"", "equal", "not-sent"),
        external_field(
            "fid-ipv6-devprefix",
            64,
            "\"20010db800000000\"",
            "equal",
            "not-sent",
        ),
        external_field(
            "fid-ipv6-deviid",
            64,
            "\"0000000000000003\"",
            "equal",
            "deviid",
        ),
        external_field(
            "fid-ipv6-appprefix",
            64,
            "\"20010db800000000\"",
            "equal",
            "not-sent",
        ),
        external_field(
            "fid-ipv6-appiid",
            64,
            "\"0000000000000004\"",
            "equal",
            "appiid",
        ),
        external_field("fid-udp-dev-port", 16, "\"1633\"", "equal", "not-sent"),
        external_field("fid-udp-app-port", 16, "\"1633\"", "equal", "not-sent"),
        external_field("fid-udp-length", 16, "null", "ignore", "compute"),
        external_field("fid-udp-checksum", 16, "null", "ignore", "compute"),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, field)| {
        if index < 14 {
            field
        } else {
            field.replace(
                "\"direction\":\"bi\"",
                "\"field_position\":2,\"direction\":\"bi\"",
            )
        }
    })
    .collect::<Vec<_>>()
    .join(",");
    let json = format!(r#"{{"rules":[{{"rule_id":12,"rule_id_length":4,"fields":[{fields}]}}]}}"#);
    let sid = SidRegistry::load_path(fixture("ietf-schc@2026-09-22.sid")).unwrap();
    RuleContext::from_json_str(&json, sid).unwrap()
}

fn embedded_external_packet() -> Vec<u8> {
    hex::decode(
        "6000000000383aff20010db8000000000000000000000002\
         20010db80000000000000000000000010104312600000000\
         60000000000811ff20010db8000000000000000000000003\
         20010db800000000000000000000000416331633000877ff",
    )
    .unwrap()
}
