use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;

use crate::{node, one_shot};
use schc_runtime::NodeRole;

#[derive(Debug, Parser)]
#[command(
    name = "r-schc",
    version,
    about = "Validate, inspect, compress, decompress, and run SCHC endpoints",
    subcommand_required = true,
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate a SID registry and Set of Rules document.
    Validate(RuleArgs),
    /// Inspect the compressor decision tree built from the loaded rules.
    Inspect(RuleArgs),
    /// Compress one complete packet into an octet-padded SCHC frame.
    Compress(CompressArgs),
    /// Decompress one octet-padded SCHC frame into a complete packet.
    Decompress(DecompressArgs),
    /// Run a long-lived SCHC endpoint.
    Run {
        #[command(subcommand)]
        command: RunCommand,
    },
}

#[derive(Debug, Subcommand)]
enum RunCommand {
    /// Run the core-side endpoint.
    Core(RunArgs),
    /// Run the device-side endpoint.
    Device(RunArgs),
}

#[derive(Debug, Clone, Args)]
pub(crate) struct RuleArgs {
    /// Path to the explicit SID registry JSON document.
    #[arg(long, value_name = "PATH")]
    pub(crate) sid: PathBuf,
    /// Path to the explicit Set of Rules CBOR document.
    #[arg(long, value_name = "PATH")]
    pub(crate) sor: PathBuf,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct ProfileArgs {
    /// Local device identifier.
    #[arg(long, value_name = "ID")]
    pub(crate) device_id: String,
    /// Optional exact eight-byte Device IID, encoded as 16 hexadecimal digits.
    #[arg(long, value_name = "HEX", value_parser = parse_iid::parse)]
    pub(crate) device_iid: Option<parse_iid::Iid>,
    /// Optional exact eight-byte Application IID, encoded as 16 hexadecimal digits.
    #[arg(long, value_name = "HEX", value_parser = parse_iid::parse)]
    pub(crate) application_iid: Option<parse_iid::Iid>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct CompressArgs {
    #[command(flatten)]
    pub(crate) rules: RuleArgs,
    #[command(flatten)]
    pub(crate) profile: ProfileArgs,
    /// Packet position and outbound direction.
    #[arg(long, value_enum)]
    pub(crate) position: Position,
    /// Complete packet bytes as strict hexadecimal text.
    #[arg(long, value_name = "HEX")]
    pub(crate) packet_hex: String,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct DecompressArgs {
    #[command(flatten)]
    pub(crate) rules: RuleArgs,
    #[command(flatten)]
    pub(crate) profile: ProfileArgs,
    /// Packet position and inbound direction.
    #[arg(long, value_enum)]
    pub(crate) position: Position,
    /// Octet-padded SCHC frame bytes as strict hexadecimal text.
    #[arg(long, value_name = "HEX")]
    pub(crate) frame_hex: String,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, ValueEnum)]
pub(crate) enum Position {
    Core,
    Device,
}

impl Position {
    pub(crate) const fn node_role(self) -> NodeRole {
        match self {
            Self::Core => NodeRole::Core,
            Self::Device => NodeRole::Device,
        }
    }
}

#[derive(Debug, Clone, Args)]
#[command(
    group(
        ArgGroup::new("packet-boundary")
            .required(true)
            .multiple(false)
            .args(["tun_name", "packet_ingress_bind"])
    )
)]
pub(crate) struct RunArgs {
    #[command(flatten)]
    pub(crate) rules: RuleArgs,
    #[command(flatten)]
    pub(crate) profile: ProfileArgs,
    /// Local SCHC link UDP address.
    #[arg(long, value_name = "ADDR")]
    pub(crate) link_bind: SocketAddr,
    /// Expected peer SCHC link UDP address.
    #[arg(long, value_name = "ADDR")]
    pub(crate) link_peer: SocketAddr,
    /// Local UDP address for complete IPv6 packet ingress.
    #[arg(
        long,
        value_name = "ADDR",
        requires = "packet_output_peer",
        conflicts_with = "tun_name",
        group = "packet-boundary"
    )]
    pub(crate) packet_ingress_bind: Option<SocketAddr>,
    /// UDP destination for reconstructed complete IPv6 packets.
    #[arg(
        long,
        value_name = "ADDR",
        requires = "packet_ingress_bind",
        conflicts_with = "tun_name"
    )]
    pub(crate) packet_output_peer: Option<SocketAddr>,
    /// Explicit Linux TUN interface name, selecting packet-device mode.
    #[arg(
        long,
        value_name = "NAME",
        conflicts_with_all = ["packet_ingress_bind", "packet_output_peer"],
        group = "packet-boundary"
    )]
    pub(crate) tun_name: Option<String>,
    /// Linux TUN MTU. Defaults to 1280 in TUN mode.
    #[arg(
        long,
        value_name = "MTU",
        value_parser = parse_tun_mtu,
        conflicts_with_all = ["packet_ingress_bind", "packet_output_peer"]
    )]
    pub(crate) tun_mtu: Option<u16>,
    /// Exit after this many successful compress or decompress operations.
    #[arg(long, value_name = "COUNT")]
    pub(crate) operation_limit: Option<usize>,
}

pub(crate) mod parse_iid {
    #[derive(Debug, Clone, Copy, Eq, PartialEq)]
    pub(crate) struct Iid(pub(crate) [u8; 8]);

    pub(crate) fn parse(value: &str) -> Result<Iid, String> {
        if value.len() != 16 {
            return Err(format!(
                "IID must contain exactly 16 hexadecimal digits (8 bytes), got {}",
                value.len()
            ));
        }
        if !value.is_ascii() {
            return Err("IID must contain only ASCII hexadecimal characters".to_owned());
        }
        let bytes = hex::decode(value)
            .map_err(|error| format!("IID contains invalid hexadecimal text: {error}"))?;
        let mut output = [0_u8; 8];
        output.copy_from_slice(&bytes);
        Ok(Iid(output))
    }
}

fn parse_tun_mtu(value: &str) -> Result<u16, String> {
    let mtu = value
        .parse::<u16>()
        .map_err(|error| format!("TUN MTU must be an unsigned 16-bit integer: {error}"))?;
    if mtu < 1_280 {
        return Err("TUN MTU must be at least 1280 for IPv6".to_owned());
    }
    Ok(mtu)
}

pub(crate) fn run() -> Result<(), Box<dyn Error>> {
    match Cli::parse().command {
        Command::Validate(args) => one_shot::validate(&args),
        Command::Inspect(args) => one_shot::inspect(&args),
        Command::Compress(args) => one_shot::compress(&args),
        Command::Decompress(args) => one_shot::decompress(&args),
        Command::Run {
            command: RunCommand::Core(args),
        } => node::run(&args, node::RunRole::Core),
        Command::Run {
            command: RunCommand::Device(args),
        } => node::run(&args, node::RunRole::Device),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn rules() -> Vec<&'static str> {
        vec!["--sid", "sid.json", "--sor", "rules.sor"]
    }

    fn profile() -> Vec<&'static str> {
        vec!["--device-id", "local-device"]
    }

    fn run_args() -> Vec<&'static str> {
        vec![
            "--link-bind",
            "127.0.0.1:10000",
            "--link-peer",
            "127.0.0.1:10001",
            "--packet-ingress-bind",
            "127.0.0.1:10002",
            "--packet-output-peer",
            "127.0.0.1:10003",
        ]
    }

    #[test]
    fn parses_one_shot_and_nested_run_commands() {
        let mut args = vec!["r-schc", "compress"];
        args.extend(rules());
        args.extend(profile());
        args.extend(["--position", "device", "--packet-hex", "6000"]);
        assert!(Cli::try_parse_from(args).is_ok());

        let mut args = vec!["r-schc", "run", "core"];
        args.extend(rules());
        args.extend(profile());
        args.extend(run_args());
        assert!(Cli::try_parse_from(args).is_ok());
    }

    #[test]
    fn parser_rejects_missing_subcommand_and_mixed_packet_modes() {
        assert!(Cli::try_parse_from(["r-schc"]).is_err());
        let mut args = vec!["r-schc", "run", "device"];
        args.extend(rules());
        args.extend(profile());
        args.extend(run_args());
        args.extend(["--tun-name", "schc-test0"]);
        assert!(Cli::try_parse_from(args).is_err());
    }

    #[test]
    fn iid_parser_is_exact_case_insensitive_hex() {
        assert_eq!(
            parse_iid::parse("AABBCCDDEEFF0011").unwrap().0,
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0, 0x11]
        );
        assert!(parse_iid::parse("0011").is_err());
        assert!(parse_iid::parse("00000000000000xz").is_err());
    }
}
