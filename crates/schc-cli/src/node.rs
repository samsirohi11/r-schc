use crate::cli::RunArgs;
use crate::context::{build_node, load_context};
#[cfg(target_os = "linux")]
use schc_runtime::linux_tun::{LinuxTunConfig, LinuxTunDevice};
#[cfg(target_os = "linux")]
use schc_runtime::packet::{
    PacketDeviceError, PacketReport, PacketTransport, PacketTransportConfig, PacketTransportError,
};
use schc_runtime::udp::{UdpError, UdpReport, UdpTransport, UdpTransportConfig};
use schc_runtime::{Node, NodeRole};
use std::error::Error;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

const READ_TIMEOUT: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum RunRole {
    Core,
    Device,
}

impl RunRole {
    const fn node_role(self) -> NodeRole {
        match self {
            Self::Core => NodeRole::Core,
            Self::Device => NodeRole::Device,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Device => "device",
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
enum PacketMode {
    Udp {
        packet_ingress_bind: std::net::SocketAddr,
        packet_output_peer: std::net::SocketAddr,
    },
    Tun {
        name: String,
        mtu: u16,
    },
}

fn packet_mode(args: &RunArgs) -> Result<PacketMode, String> {
    match (
        &args.tun_name,
        args.packet_ingress_bind,
        args.packet_output_peer,
    ) {
        (Some(name), None, None) => Ok(PacketMode::Tun {
            name: name.clone(),
            mtu: args.tun_mtu.unwrap_or(1_280),
        }),
        (None, Some(packet_ingress_bind), Some(packet_output_peer)) if args.tun_mtu.is_none() => {
            Ok(PacketMode::Udp {
                packet_ingress_bind,
                packet_output_peer,
            })
        }
        _ => Err(
            "choose either --tun-name or both --packet-ingress-bind and --packet-output-peer"
                .to_owned(),
        ),
    }
}

pub(crate) fn run(args: &RunArgs, role: RunRole) -> Result<(), Box<dyn Error>> {
    let packet_mode = packet_mode(args)?;
    let context = load_context(&args.rules)?;
    let node = build_node(&args.profile, context, role.node_role())?;
    match packet_mode {
        PacketMode::Udp {
            packet_ingress_bind,
            packet_output_peer,
        } => run_udp_mode(
            node,
            role,
            args.link_bind,
            args.link_peer,
            packet_ingress_bind,
            packet_output_peer,
            args.operation_limit,
        ),
        PacketMode::Tun { name, mtu } => run_tun_mode(
            node,
            role,
            args.link_bind,
            args.link_peer,
            name,
            mtu,
            args.operation_limit,
        ),
    }
}

fn run_udp_mode(
    node: Node,
    role: RunRole,
    link_bind: SocketAddr,
    link_peer: SocketAddr,
    packet_ingress_bind: SocketAddr,
    packet_output_peer: SocketAddr,
    operation_limit: Option<usize>,
) -> Result<(), Box<dyn Error>> {
    let config = UdpTransportConfig {
        link_bind,
        link_peer,
        packet_ingress_bind,
        packet_output_peer,
    };
    let transport = UdpTransport::bind(node, config)?;
    transport.set_read_timeout(Some(READ_TIMEOUT))?;

    println!(
        "READY role={} link_bind={} packet_ingress_bind={} link_peer={} packet_output_peer={}",
        role.name(),
        transport.link_local_addr()?,
        transport.packet_ingress_local_addr()?,
        transport.link_peer(),
        transport.packet_output_peer(),
    );
    io::Write::flush(&mut io::stdout())?;
    run_udp_loop(&transport, operation_limit)
}

fn run_udp_loop(
    transport: &UdpTransport,
    operation_limit: Option<usize>,
) -> Result<(), Box<dyn Error>> {
    let mut successful_operations = 0_usize;
    if operation_limit == Some(0) {
        return Ok(());
    }

    loop {
        successful_operations =
            run_udp_one("outbound", transport.outbound_once(), successful_operations)?;
        if reached_limit(successful_operations, operation_limit) {
            return Ok(());
        }

        successful_operations =
            run_udp_one("inbound", transport.inbound_once(), successful_operations)?;
        if reached_limit(successful_operations, operation_limit) {
            return Ok(());
        }
    }
}

fn run_udp_one(
    label: &str,
    result: Result<UdpReport, UdpError>,
    successful_operations: usize,
) -> Result<usize, Box<dyn Error>> {
    match result {
        Ok(report) => {
            print_report(
                label,
                report.rule_id,
                report.received_bytes,
                report.sent_bytes,
            );
            Ok(successful_operations + 1)
        }
        Err(error) if is_timeout(&error) => Ok(successful_operations),
        Err(error) if is_recoverable(&error) => {
            eprintln!("drop operation={label}: {error}");
            Ok(successful_operations)
        }
        Err(error) => Err(Box::new(error)),
    }
}

#[cfg(target_os = "linux")]
fn run_tun_mode(
    node: Node,
    role: RunRole,
    link_bind: SocketAddr,
    link_peer: SocketAddr,
    name: String,
    mtu: u16,
    operation_limit: Option<usize>,
) -> Result<(), Box<dyn Error>> {
    let device = LinuxTunDevice::create(LinuxTunConfig::new(name, mtu))?;
    let actual_name = device.interface_name().to_owned();
    let config = PacketTransportConfig {
        link_bind,
        link_peer,
    };
    let mut transport = PacketTransport::bind(node, device, config)?;
    transport.set_read_timeout(Some(READ_TIMEOUT))?;

    println!(
        "READY role={} tun_name={} mtu={} link_bind={} link_peer={}",
        role.name(),
        actual_name,
        mtu,
        transport.link_local_addr()?,
        transport.link_peer(),
    );
    io::Write::flush(&mut io::stdout())?;
    run_tun_loop(&mut transport, operation_limit)
}

#[cfg(not(target_os = "linux"))]
fn run_tun_mode(
    _node: Node,
    _role: RunRole,
    _link_bind: SocketAddr,
    _link_peer: SocketAddr,
    _name: String,
    _mtu: u16,
    _operation_limit: Option<usize>,
) -> Result<(), Box<dyn Error>> {
    Err("TUN packet-device mode is only supported on Linux".into())
}

#[cfg(target_os = "linux")]
fn run_tun_loop(
    transport: &mut PacketTransport<LinuxTunDevice>,
    operation_limit: Option<usize>,
) -> Result<(), Box<dyn Error>> {
    let mut successful_operations = 0_usize;
    if operation_limit == Some(0) {
        return Ok(());
    }

    loop {
        successful_operations =
            run_tun_one("outbound", transport.outbound_once(), successful_operations)?;
        if reached_limit(successful_operations, operation_limit) {
            return Ok(());
        }

        successful_operations =
            run_tun_one("inbound", transport.inbound_once(), successful_operations)?;
        if reached_limit(successful_operations, operation_limit) {
            return Ok(());
        }
    }
}

#[cfg(target_os = "linux")]
fn run_tun_one(
    label: &str,
    result: Result<PacketReport, PacketTransportError>,
    successful_operations: usize,
) -> Result<usize, Box<dyn Error>> {
    match result {
        Ok(report) => {
            print_report(
                label,
                report.rule_id,
                report.received_bytes,
                report.sent_bytes,
            );
            Ok(successful_operations + 1)
        }
        Err(error) if is_packet_timeout(label, &error) => Ok(successful_operations),
        Err(error) if is_packet_recoverable(&error) => {
            eprintln!("drop operation={label}: {error}");
            Ok(successful_operations)
        }
        Err(error) => Err(Box::new(error)),
    }
}

fn print_report(label: &str, rule_id: schc_core::RuleId, received_bytes: usize, sent_bytes: usize) {
    eprintln!(
        "operation={label} rule={}/{} received={received_bytes} sent={sent_bytes}",
        rule_id.value(),
        rule_id.bit_len()
    );
}

fn reached_limit(successful_operations: usize, operation_limit: Option<usize>) -> bool {
    operation_limit.is_some_and(|limit| successful_operations >= limit)
}

fn is_timeout(error: &UdpError) -> bool {
    matches!(
        error,
        UdpError::Io(source)
            if matches!(source.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
    )
}

fn is_recoverable(error: &UdpError) -> bool {
    matches!(
        error,
        UdpError::InvalidIpv6(_) | UdpError::Runtime(_) | UdpError::UnexpectedLinkPeer { .. }
    )
}

#[cfg(target_os = "linux")]
fn is_packet_timeout(operation: &str, error: &PacketTransportError) -> bool {
    let kind = match error {
        PacketTransportError::Io(source) => source.kind(),
        PacketTransportError::Device(PacketDeviceError::Io(source)) if operation == "outbound" => {
            source.kind()
        }
        _ => return false,
    };
    matches!(kind, io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
}

#[cfg(target_os = "linux")]
fn is_packet_recoverable(error: &PacketTransportError) -> bool {
    matches!(
        error,
        PacketTransportError::InvalidIpv6(_)
            | PacketTransportError::Runtime(_)
            | PacketTransportError::UnexpectedLinkPeer { .. }
    )
}
