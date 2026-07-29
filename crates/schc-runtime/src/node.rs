use crate::{DecodedResult, DeviceId, EncodedResult, Endpoint, PacketFlow, Runtime, RuntimeError};

/// The role of a node participating in a point-to-point SCHC link.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum NodeRole {
    /// Compresses downlink packets and decompresses uplink packets.
    Core,
    /// Compresses uplink packets and decompresses downlink packets.
    Device,
}

impl NodeRole {
    /// Returns the only valid outbound endpoint and flow for this role.
    #[must_use]
    pub const fn outbound(self) -> (Endpoint, PacketFlow) {
        match self {
            Self::Core => (Endpoint::Core, PacketFlow::Downlink),
            Self::Device => (Endpoint::Device, PacketFlow::Uplink),
        }
    }

    /// Returns the only valid inbound endpoint and flow for this role.
    #[must_use]
    pub const fn inbound(self) -> (Endpoint, PacketFlow) {
        match self {
            Self::Core => (Endpoint::Core, PacketFlow::Uplink),
            Self::Device => (Endpoint::Device, PacketFlow::Downlink),
        }
    }
}

/// A point-to-point node facade around one SCHC runtime.
#[derive(Debug)]
pub struct Node {
    runtime: Runtime,
    role: NodeRole,
}

impl Node {
    /// Creates a node with a fixed role and one owned runtime.
    #[must_use]
    pub const fn new(runtime: Runtime, role: NodeRole) -> Self {
        Self { runtime, role }
    }

    /// Returns this node's configured role.
    #[must_use]
    pub const fn role(&self) -> NodeRole {
        self.role
    }

    /// Returns the local device identifier without serializing it.
    #[must_use]
    pub const fn device_id(&self) -> &DeviceId {
        self.runtime.device_id()
    }

    /// Returns the underlying runtime for read-only inspection.
    #[must_use]
    pub const fn runtime(&self) -> &Runtime {
        &self.runtime
    }

    /// Compresses one outbound packet into a raw padded SCHC Packet.
    ///
    /// The returned frame bytes contain only the SCHC Packet and its canonical
    /// zero padding. No device identifier or bit-length metadata is added.
    ///
    /// # Errors
    ///
    /// Returns a runtime error when compression fails.
    pub fn outbound(&self, packet: &[u8]) -> Result<EncodedResult, RuntimeError> {
        let (endpoint, flow) = self.role.outbound();
        self.runtime
            .encode_detailed(self.device_id(), endpoint, flow, packet)
    }

    /// Decompresses one raw padded SCHC Packet received from the peer.
    ///
    /// # Errors
    ///
    /// Returns a runtime error when padded decompression fails.
    pub fn inbound(&self, bytes: &[u8]) -> Result<DecodedResult, RuntimeError> {
        let (endpoint, flow) = self.role.inbound();
        self.runtime
            .decode_padded_detailed(self.device_id(), endpoint, flow, bytes)
    }
}
