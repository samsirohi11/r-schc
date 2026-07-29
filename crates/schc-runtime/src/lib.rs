#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Small synchronous SCHC runtime bindings.

#[cfg(target_os = "linux")]
pub mod linux_tun;
pub mod packet;
pub mod udp;

mod frame;
mod identity;
mod node;
mod profile;
mod runtime;

pub use frame::{DecodedResult, EncodedResult, FrameError, SchcFrame};
pub use identity::{DeviceId, DeviceIdError};
pub use node::{Node, NodeRole};
pub use profile::{DeviceProfile, IidKind, ProfileError};
pub use runtime::{Endpoint, Operation, PacketFlow, Runtime, RuntimeError};

#[cfg(test)]
mod runtime_tests;
