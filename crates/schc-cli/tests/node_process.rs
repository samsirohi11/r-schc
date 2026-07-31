use std::io::{self, BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const STARTUP_ATTEMPTS: usize = 8;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const OUTPUT_TIMEOUT: Duration = Duration::from_secs(5);

struct Topology {
    device_link: Option<UdpSocket>,
    core_link: Option<UdpSocket>,
    device_ingress: Option<UdpSocket>,
    core_ingress: Option<UdpSocket>,
    device_link_addr: SocketAddr,
    core_link_addr: SocketAddr,
    device_ingress_addr: SocketAddr,
    core_ingress_addr: SocketAddr,
    device_output: UdpSocket,
    core_output: UdpSocket,
    device_output_addr: SocketAddr,
    core_output_addr: SocketAddr,
}

fn reserve_topology() -> io::Result<Topology> {
    let (device_link, device_link_addr) = reserve_socket()?;
    let (core_link, core_link_addr) = reserve_socket()?;
    let (device_ingress, device_ingress_addr) = reserve_socket()?;
    let (core_ingress, core_ingress_addr) = reserve_socket()?;
    let (device_output, device_output_addr) = reserve_output_socket()?;
    let (core_output, core_output_addr) = reserve_output_socket()?;
    Ok(Topology {
        device_link: Some(device_link),
        core_link: Some(core_link),
        device_ingress: Some(device_ingress),
        core_ingress: Some(core_ingress),
        device_link_addr,
        core_link_addr,
        device_ingress_addr,
        core_ingress_addr,
        device_output,
        core_output,
        device_output_addr,
        core_output_addr,
    })
}

fn reserve_socket() -> io::Result<(UdpSocket, SocketAddr)> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let address = socket.local_addr()?;
    Ok((socket, address))
}

fn reserve_output_socket() -> io::Result<(UdpSocket, SocketAddr)> {
    let (socket, address) = reserve_socket()?;
    socket.set_read_timeout(Some(OUTPUT_TIMEOUT))?;
    Ok((socket, address))
}

struct ChildReport {
    status: ExitStatus,
    stderr: String,
}

struct ChildPair {
    device: Option<Child>,
    core: Option<Child>,
}

impl ChildPair {
    fn new() -> Self {
        Self {
            device: None,
            core: None,
        }
    }

    fn set_device(&mut self, child: Child) {
        debug_assert!(self.device.is_none());
        self.device = Some(child);
    }

    fn set_core(&mut self, child: Child) {
        debug_assert!(self.core.is_none());
        self.core = Some(child);
    }

    fn device_mut(&mut self) -> Option<&mut Child> {
        self.device.as_mut()
    }

    fn core_mut(&mut self) -> Option<&mut Child> {
        self.core.as_mut()
    }

    fn wait_all(&mut self) -> io::Result<(ChildReport, ChildReport)> {
        let device = wait_child(self.device.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "device child was not started")
        })?)?;
        let core = wait_child(self.core.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "core child was not started")
        })?)?;

        if device.status.success() && core.status.success() {
            self.device.take();
            self.core.take();
        }
        Ok((device, core))
    }
}

impl Drop for ChildPair {
    fn drop(&mut self) {
        for child in [&mut self.device, &mut self.core] {
            let Some(child) = child.as_mut() else {
                continue;
            };
            if !matches!(child.try_wait(), Ok(Some(_))) {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
}

fn start_pair() -> Result<(Topology, ChildPair, String, String), String> {
    let mut last_error = String::new();
    for attempt in 1..=STARTUP_ATTEMPTS {
        let Ok(mut topology) = reserve_topology() else {
            last_error = format!("attempt {attempt}: could not reserve UDP topology");
            continue;
        };
        let mut children = ChildPair::new();

        // The CLI intentionally reports actual addresses but cannot receive
        // inherited descriptors. Keep the peer and output sockets reserved,
        // release each child's two local sockets immediately before spawning,
        // and retry the complete startup a bounded number of times if another
        // process wins the tiny close/rebind window.
        drop(topology.device_link.take());
        drop(topology.device_ingress.take());
        let device = match spawn_node("device", &topology, 2) {
            Ok(child) => child,
            Err(error) => {
                last_error = format!("attempt {attempt}: device spawn failed: {error}");
                continue;
            }
        };
        children.set_device(device);
        let device_ready = match children.device_mut() {
            Some(child) => wait_ready(child),
            None => Err("device child was not stored".to_owned()),
        };
        let device_ready = match device_ready {
            Ok(line) => line,
            Err(error) => {
                last_error = format!("attempt {attempt}: device readiness failed: {error}");
                continue;
            }
        };

        drop(topology.core_link.take());
        drop(topology.core_ingress.take());
        let core = match spawn_node("core", &topology, 2) {
            Ok(child) => child,
            Err(error) => {
                last_error = format!("attempt {attempt}: core spawn failed: {error}");
                continue;
            }
        };
        children.set_core(core);
        let core_ready = match children.core_mut() {
            Some(child) => wait_ready(child),
            None => Err("core child was not stored".to_owned()),
        };
        let core_ready = match core_ready {
            Ok(line) => line,
            Err(error) => {
                last_error = format!("attempt {attempt}: core readiness failed: {error}");
                continue;
            }
        };
        return Ok((topology, children, device_ready, core_ready));
    }
    Err(format!(
        "no two-process topology became ready after {STARTUP_ATTEMPTS} attempts: {last_error}"
    ))
}

fn spawn_node(role: &str, topology: &Topology, operation_limit: usize) -> io::Result<Child> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let sid = manifest.join("../../fixtures/core/ietf-schc@2026-05-07.sid");
    let sor = manifest.join("../../fixtures/core/core.sor");
    let (link_bind, link_peer, packet_ingress_bind, packet_output_peer) = match role {
        "device" => (
            topology.device_link_addr,
            topology.core_link_addr,
            topology.device_ingress_addr,
            topology.device_output_addr,
        ),
        "core" => (
            topology.core_link_addr,
            topology.device_link_addr,
            topology.core_ingress_addr,
            topology.core_output_addr,
        ),
        _ => unreachable!("test supplied an invalid role"),
    };
    Command::new(env!("CARGO_BIN_EXE_r-schc"))
        .args([
            "run",
            role,
            "--sid",
            sid.to_str().expect("fixture path is UTF-8"),
            "--sor",
            sor.to_str().expect("fixture path is UTF-8"),
            "--device-id",
            "process-test-device",
            "--link-bind",
            &link_bind.to_string(),
            "--link-peer",
            &link_peer.to_string(),
            "--packet-ingress-bind",
            &packet_ingress_bind.to_string(),
            "--packet-output-peer",
            &packet_output_peer.to_string(),
            "--device-iid",
            "0000000000000001",
            "--application-iid",
            "0000000000000002",
            "--operation-limit",
            &operation_limit.to_string(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

fn wait_ready(child: &mut Child) -> Result<String, String> {
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "child stdout was not piped".to_owned())?;
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stdout)
            .read_line(&mut line)
            .map(|bytes| (bytes, line))
            .map_err(|error| error.to_string());
        let _ = sender.send(result);
    });
    match receiver.recv_timeout(STARTUP_TIMEOUT) {
        Ok(Ok((bytes, line))) if bytes > 0 && line.starts_with("READY ") => Ok(line),
        Ok(Ok((_bytes, line))) => Err(format!("unexpected readiness output: {line:?}")),
        Ok(Err(error)) => Err(error),
        Err(error) => Err(format!("timed out waiting for readiness: {error}")),
    }
}

fn wait_child(child: &mut Child) -> io::Result<ChildReport> {
    let deadline = Instant::now() + OUTPUT_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait()? {
            let mut stderr = String::new();
            if let Some(mut stream) = child.stderr.take() {
                use std::io::Read;
                stream.read_to_string(&mut stderr)?;
            }
            return Ok(ChildReport { status, stderr });
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "child did not exit within the process-test timeout",
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn run_cli(args: &[String]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_r-schc"))
        .args(args)
        .output()
        .expect("r-schc process should start")
}

fn fixture_paths() -> (String, String) {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    (
        manifest
            .join("../../fixtures/core/ietf-schc@2026-05-07.sid")
            .to_str()
            .expect("fixture path is UTF-8")
            .to_owned(),
        manifest
            .join("../../fixtures/core/core.sor")
            .to_str()
            .expect("fixture path is UTF-8")
            .to_owned(),
    )
}

fn run_rule_args(command: &str) -> Vec<String> {
    let (sid, sor) = fixture_paths();
    vec![
        command.to_owned(),
        "--sid".to_owned(),
        sid,
        "--sor".to_owned(),
        sor,
    ]
}

fn run_profile_args(args: &mut Vec<String>) {
    args.extend([
        "--device-id".to_owned(),
        "process-test-device".to_owned(),
        "--device-iid".to_owned(),
        "0000000000000001".to_owned(),
        "--application-iid".to_owned(),
        "0000000000000002".to_owned(),
    ]);
}

fn assert_success(output: &std::process::Output) {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_detailed_inspect_output(output: &std::process::Output) {
    let inspect_lines = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert_eq!(inspect_lines[0], "rules=10");
    assert_eq!(inspect_lines[1], "nodes=114 branches=113");
    assert_eq!(inspect_lines[2], "root");
    assert_eq!(
        inspect_lines[3],
        "├── rule=25/8 nature=no-compression entries=0"
    );
    assert_eq!(
        inspect_lines[4],
        "└── entry=0 field=ipv6:fid-ipv6-version length=4b position=1 direction=bi target=0x06 match=equal cda=not-sent"
    );
    assert_eq!(
        inspect_lines
            .iter()
            .filter(|line| {
                line.as_str()
                    == "└── entry=0 field=ipv6:fid-ipv6-version length=4b position=1 direction=bi target=0x06 match=equal cda=not-sent"
            })
            .count(),
        1
    );

    let rule_nodes = inspect_lines
        .iter()
        .filter(|line| line.contains("rule="))
        .collect::<Vec<_>>();
    assert_eq!(rule_nodes.len(), 10);
    let expected_rule_order = [
        "25/8", "17/8", "16/8", "18/8", "19/8", "24/8", "21/8", "22/8", "23/8", "20/8",
    ];
    for (line, rule_id) in rule_nodes.iter().zip(expected_rule_order) {
        assert!(line.contains(&format!("rule={rule_id} ")));
        assert!(line.contains("├── rule=") || line.contains("└── rule="));
        assert!(!line.contains("entry="));
    }

    let assert_nested = |expected: &str| {
        let line = inspect_lines
            .iter()
            .find(|line| line.ends_with(expected))
            .unwrap_or_else(|| panic!("missing nested inspect line: {expected}"));
        assert!(line.len() > expected.len(), "line was not nested: {line}");
    };
    assert_nested(
        "├── entry=4 field=ipv6:fid-ipv6-nextheader length=8b position=1 direction=bi target=0x11 match=equal cda=not-sent",
    );
    assert_nested(
        "└── entry=4 field=ipv6:fid-ipv6-nextheader length=8b position=1 direction=bi target=0x3a match=equal cda=not-sent",
    );
    assert_nested(
        "└── entry=22 field=payload length=variable-bytes position=1 direction=bi target=0x match=ignore cda=value-sent",
    );
    assert_nested(
        "└── entry=20 field=coap-option:11 length=variable-bytes position=1 direction=up target=mapping=[0x63,0x73] match=mapping cda=mapping-sent",
    );
    assert_nested(
        "└── entry=21 field=coap-option:12 length=variable-bits position=1 direction=up target=mapping=[0x8d,0x8e] match=mapping cda=mapping-sent",
    );
    assert_nested(
        "└── entry=14 field=payload length=variable-bits position=1 direction=bi target=0x6162636465666768696a6b6c6d6e match=msb:8 cda=lsb",
    );
    assert_nested(
        "└── entry=7 field=ipv6:fid-ipv6-deviid length=64b position=1 direction=bi target=0x0000000000000001 match=equal cda=device-iid",
    );
    assert_nested(
        "└── entry=9 field=ipv6:fid-ipv6-appiid length=64b position=1 direction=bi target=0x0000000000000002 match=equal cda=application-iid",
    );
}

fn spawn_invalid_sid_node(topology: &Topology) -> io::Result<Child> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let sor = manifest.join("../../fixtures/core/core.sor");
    let link_bind = topology.device_link_addr.to_string();
    let link_peer = topology.core_link_addr.to_string();
    let packet_ingress_bind = topology.device_ingress_addr.to_string();
    let packet_output_peer = topology.device_output_addr.to_string();
    Command::new(env!("CARGO_BIN_EXE_r-schc"))
        .args(["run", "device", "--sid"])
        .arg(&sor)
        .args(["--sor"])
        .arg(sor)
        .args([
            "--device-id",
            "failure-test-device",
            "--link-bind",
            &link_bind,
            "--link-peer",
            &link_peer,
            "--packet-ingress-bind",
            &packet_ingress_bind,
            "--packet-output-peer",
            &packet_output_peer,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
}

fn packet(hex: &str) -> Vec<u8> {
    hex::decode(hex).expect("canonical packet hex is valid")
}

#[test]
fn two_processes_ignore_malformed_packets_and_exchange_exact_ipv6_packets_in_both_directions() {
    let (topology, mut children, device_ready, core_ready) =
        start_pair().expect("two-process SCHC topology should start");
    assert!(device_ready.contains(&format!(
        "link_bind={} packet_ingress_bind={}",
        topology.device_link_addr, topology.device_ingress_addr
    )));
    assert!(core_ready.contains(&format!(
        "link_bind={} packet_ingress_bind={}",
        topology.core_link_addr, topology.core_ingress_addr
    )));

    let uplink = packet(
        "600000000015114020010db8000000000000000000000001\
         20010db80000000000000000000000021633163300156bb742011234aabbb163118dff4f4b",
    );
    let downlink = packet(
        "6000000000383a2020010db8000000000000000000000002\
         20010db8000000000000000000000001010431260000000060000000000811ff\
         20010db800000000000000000000000120010db80000000000000000000000021633163300087803",
    );
    let ingress_sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let malformed = [0_u8];
    ingress_sender
        .send_to(&malformed, topology.device_ingress_addr)
        .unwrap();
    ingress_sender
        .send_to(&malformed, topology.core_ingress_addr)
        .unwrap();
    ingress_sender
        .send_to(&uplink, topology.device_ingress_addr)
        .unwrap();
    ingress_sender
        .send_to(&downlink, topology.core_ingress_addr)
        .unwrap();

    let mut received = vec![0_u8; 65_535];
    let (uplink_len, _) = topology.core_output.recv_from(&mut received).unwrap();
    assert_eq!(&received[..uplink_len], uplink.as_slice());
    let (downlink_len, _) = topology.device_output.recv_from(&mut received).unwrap();
    assert_eq!(&received[..downlink_len], downlink.as_slice());

    let (device, core) = children.wait_all().expect("children should be reapable");
    assert_eq!(
        device.status.code(),
        Some(0),
        "device stderr: {}",
        device.stderr
    );
    assert_eq!(core.status.code(), Some(0), "core stderr: {}", core.stderr);
    assert!(device.stderr.contains("drop operation=outbound"));
    assert!(core.stderr.contains("drop operation=outbound"));
    assert!(device
        .stderr
        .contains("operation=outbound rule=16/8 received=61 sent=9"));
    assert!(device
        .stderr
        .contains("operation=inbound rule=21/8 received=1 sent=96"));
    assert!(core
        .stderr
        .contains("operation=outbound rule=21/8 received=96 sent=1"));
    assert!(core
        .stderr
        .contains("operation=inbound rule=16/8 received=9 sent=61"));
}

#[test]
fn one_shot_commands_validate_inspect_compress_and_decompress_exactly() {
    let packet_hex = concat!(
        "600000000015114020010db8000000000000000000000001",
        "20010db80000000000000000000000021633163300156bb742011234aabbb163118dff4f4b"
    );

    let validate = run_cli(&run_rule_args("validate"));
    assert_success(&validate);
    assert_eq!(
        String::from_utf8_lossy(&validate.stdout),
        "valid rules=10\n"
    );

    let inspect = run_cli(&run_rule_args("inspect"));
    assert_success(&inspect);
    let repeat_inspect = run_cli(&run_rule_args("inspect"));
    assert_success(&repeat_inspect);
    assert_eq!(inspect.stdout, repeat_inspect.stdout);
    assert_detailed_inspect_output(&inspect);

    let mut compress = run_rule_args("compress");
    run_profile_args(&mut compress);
    compress.extend([
        "--position".to_owned(),
        "device".to_owned(),
        "--packet-hex".to_owned(),
        packet_hex.to_owned(),
    ]);
    let compressed = run_cli(&compress);
    assert_success(&compressed);
    let compressed_lines = String::from_utf8_lossy(&compressed.stdout)
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert_eq!(compressed_lines.len(), 3);
    assert!(compressed_lines[0].starts_with("rule="));
    let meaningful_bits = compressed_lines[1]
        .strip_prefix("bits=")
        .expect("compress reports meaningful bits")
        .parse::<usize>()
        .expect("meaningful bits are numeric");
    assert!(meaningful_bits > 0);
    let frame_hex = compressed_lines[2]
        .strip_prefix("schc=")
        .expect("compress reports SCHC bytes");
    assert!(!frame_hex.is_empty());
    assert!(frame_hex
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));

    let mut decompress = run_rule_args("decompress");
    run_profile_args(&mut decompress);
    decompress.extend([
        "--position".to_owned(),
        "core".to_owned(),
        "--frame-hex".to_owned(),
        frame_hex.to_owned(),
    ]);
    let decompressed = run_cli(&decompress);
    assert_success(&decompressed);
    assert_eq!(
        String::from_utf8_lossy(&decompressed.stdout),
        format!("{}\npacket={packet_hex}\n", compressed_lines[0])
    );

    let mut malformed = run_rule_args("compress");
    run_profile_args(&mut malformed);
    malformed.extend([
        "--position".to_owned(),
        "device".to_owned(),
        "--packet-hex".to_owned(),
        "abc".to_owned(),
    ]);
    let malformed_output = run_cli(&malformed);
    assert!(!malformed_output.status.success());
    let malformed_stderr = String::from_utf8_lossy(&malformed_output.stderr);
    assert!(malformed_stderr.starts_with("r-schc: "));
    assert!(malformed_stderr.contains("even number"));
}

#[test]
fn binary_validates_invalid_sid_before_binding_reserved_transport_addresses() {
    let topology = reserve_topology().expect("UDP addresses should be reservable");
    let mut child = spawn_invalid_sid_node(&topology).expect("invalid-SID process should start");
    let report = wait_child(&mut child).expect("invalid SID should fail promptly");
    assert_eq!(report.status.code(), Some(1), "stderr: {}", report.stderr);
    assert!(
        report.stderr.starts_with("r-schc: "),
        "stderr: {}",
        report.stderr
    );
    assert!(
        report.stderr.contains("json parse error"),
        "stderr: {}",
        report.stderr
    );
}
