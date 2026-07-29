use crate::{DecodedResult, DeviceId, DeviceProfile, EncodedResult, FrameError, SchcFrame};
use schc_core::{
    Compressor, Decompressor, Direction, ExternalValueProvider, FieldRef, Position, RuleContext,
    SchcError,
};
use std::sync::Arc;
use thiserror::Error;

const IID_BITS: usize = 64;

/// The semantic endpoint participating in an operation.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum Endpoint {
    /// The core-network endpoint.
    Core,
    /// The device endpoint.
    Device,
}

/// Packet flow direction for an encode or decode operation.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum PacketFlow {
    /// Device-to-core uplink traffic.
    Uplink,
    /// Core-to-device downlink traffic.
    Downlink,
}

/// Errors returned by the synchronous runtime.
#[derive(Debug, Error)]
pub enum RuntimeError {
    /// The endpoint and flow do not form a supported operation path.
    #[error("invalid {operation:?} path for {endpoint:?} and {flow:?}")]
    InvalidPath {
        /// Operation that attempted the path.
        operation: Operation,
        /// Endpoint supplied by the caller.
        endpoint: Endpoint,
        /// Packet flow supplied by the caller.
        flow: PacketFlow,
    },
    /// The request identity does not match the one-device runtime.
    #[error("request device does not match this runtime")]
    WrongDevice,
    /// The core produced a compressed datagram with non-canonical frame storage.
    #[error("SCHC core produced an invalid compressed frame: {0}")]
    InvalidFrame(#[from] FrameError),
    /// Fragmentation is intentionally unsupported by P0.
    #[error("fragmentation is unsupported by schc-runtime")]
    UnsupportedFragmentation(#[source] SchcError),
    /// A non-fragmentation SCHC core operation failed.
    #[error("SCHC core operation failed: {0}")]
    Core(#[source] SchcError),
}

/// Identifies an encode or decode operation in a path error.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum Operation {
    /// Packet compression.
    Encode,
    /// SCHC decompression.
    Decode,
}

/// A one-device synchronous SCHC runtime.
#[derive(Debug)]
pub struct Runtime {
    device_id: DeviceId,
    compressor: Compressor,
    decompressor: Decompressor,
}

impl Runtime {
    /// Builds a one-device runtime from a loaded rule context and profile.
    ///
    /// # Errors
    ///
    /// Returns a wrapped core error when compressor or decompressor
    /// construction fails.
    pub fn new(
        device_id: DeviceId,
        rule_context: RuleContext,
        profile: DeviceProfile,
    ) -> Result<Self, RuntimeError> {
        let compressor = Compressor::new(rule_context.clone()).map_err(map_core_error)?;
        let provider = DeviceBoundProvider { profile };
        let decompressor =
            Decompressor::with_external_value_provider(rule_context, Arc::new(provider))
                .map_err(map_core_error)?;
        Ok(Self {
            device_id,
            compressor,
            decompressor,
        })
    }

    /// Returns the device identifier bound to this runtime.
    #[must_use]
    pub const fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    /// Encodes one packet and reports the selected `RuleID`.
    ///
    /// # Errors
    ///
    /// Returns a typed runtime error for a wrong device, invalid endpoint path,
    /// unsupported fragmentation, non-canonical core output, or a core failure.
    pub fn encode_detailed(
        &self,
        device: &DeviceId,
        endpoint: Endpoint,
        flow: PacketFlow,
        packet: &[u8],
    ) -> Result<EncodedResult, RuntimeError> {
        self.ensure_device(device)?;
        let direction = encode_direction(endpoint, flow)?;
        let compressed = self
            .compressor
            .compress(direction, packet)
            .map_err(map_core_error)?;
        let rule_id = compressed.rule_id();
        let frame = SchcFrame::new(compressed.bytes().to_vec(), compressed.bit_len())?;
        Ok(EncodedResult::new(frame, rule_id))
    }

    /// Encodes one packet using explicit device, endpoint, and flow metadata.
    ///
    /// This compatibility wrapper returns only the exact-bit frame.
    ///
    /// # Errors
    ///
    /// Returns the errors described by [`Self::encode_detailed`].
    pub fn encode(
        &self,
        device: &DeviceId,
        endpoint: Endpoint,
        flow: PacketFlow,
        packet: &[u8],
    ) -> Result<SchcFrame, RuntimeError> {
        self.encode_detailed(device, endpoint, flow, packet)
            .map(EncodedResult::into_frame)
    }

    /// Decodes one exact-bit frame and reports the matched `RuleID`.
    ///
    /// # Errors
    ///
    /// Returns a typed runtime error for a wrong device, invalid endpoint path,
    /// unsupported fragmentation, or a core failure.
    pub fn decode_detailed(
        &self,
        device: &DeviceId,
        endpoint: Endpoint,
        flow: PacketFlow,
        frame: &SchcFrame,
    ) -> Result<DecodedResult, RuntimeError> {
        self.ensure_device(device)?;
        let position = decode_position(endpoint, flow)?;
        let decoded = self
            .decompressor
            .decompress_with_bit_len_detailed(position, frame.bytes(), frame.bit_len())
            .map_err(map_core_error)?;
        let rule_id = decoded.rule_id();
        Ok(DecodedResult::new(decoded.into_packet(), rule_id))
    }

    /// Decodes one exact-bit frame using explicit device, endpoint, and flow metadata.
    ///
    /// This compatibility wrapper returns only reconstructed packet bytes.
    ///
    /// # Errors
    ///
    /// Returns the errors described by [`Self::decode_detailed`].
    pub fn decode(
        &self,
        device: &DeviceId,
        endpoint: Endpoint,
        flow: PacketFlow,
        frame: &SchcFrame,
    ) -> Result<Vec<u8>, RuntimeError> {
        self.decode_detailed(device, endpoint, flow, frame)
            .map(DecodedResult::into_packet)
    }

    /// Decodes raw octet-padded SCHC Packet bytes and reports the matched `RuleID`.
    ///
    /// The input contains only the SCHC Packet and lower-layer zero padding.
    /// No meaningful bit length or runtime metadata is carried in the bytes.
    ///
    /// # Errors
    ///
    /// Returns the errors described by the core padded decompression operation.
    pub fn decode_padded_detailed(
        &self,
        device: &DeviceId,
        endpoint: Endpoint,
        flow: PacketFlow,
        bytes: &[u8],
    ) -> Result<DecodedResult, RuntimeError> {
        self.ensure_device(device)?;
        let position = decode_position(endpoint, flow)?;
        let decoded = self
            .decompressor
            .decompress_detailed(position, bytes)
            .map_err(map_core_error)?;
        let rule_id = decoded.rule_id();
        Ok(DecodedResult::new(decoded.into_packet(), rule_id))
    }

    /// Decodes raw octet-padded SCHC Packet bytes.
    ///
    /// This compatibility wrapper returns only reconstructed packet bytes.
    ///
    /// # Errors
    ///
    /// Returns the errors described by [`Self::decode_padded_detailed`].
    pub fn decode_padded(
        &self,
        device: &DeviceId,
        endpoint: Endpoint,
        flow: PacketFlow,
        bytes: &[u8],
    ) -> Result<Vec<u8>, RuntimeError> {
        self.decode_padded_detailed(device, endpoint, flow, bytes)
            .map(DecodedResult::into_packet)
    }

    fn ensure_device(&self, device: &DeviceId) -> Result<(), RuntimeError> {
        if device == &self.device_id {
            Ok(())
        } else {
            Err(RuntimeError::WrongDevice)
        }
    }
}

fn encode_direction(endpoint: Endpoint, flow: PacketFlow) -> Result<Direction, RuntimeError> {
    match (endpoint, flow) {
        (Endpoint::Device, PacketFlow::Uplink) => Ok(Direction::Up),
        (Endpoint::Core, PacketFlow::Downlink) => Ok(Direction::Down),
        _ => Err(RuntimeError::InvalidPath {
            operation: Operation::Encode,
            endpoint,
            flow,
        }),
    }
}

fn decode_position(endpoint: Endpoint, flow: PacketFlow) -> Result<Position, RuntimeError> {
    match (endpoint, flow) {
        (Endpoint::Core, PacketFlow::Uplink) => Ok(Position::Core),
        (Endpoint::Device, PacketFlow::Downlink) => Ok(Position::Device),
        _ => Err(RuntimeError::InvalidPath {
            operation: Operation::Decode,
            endpoint,
            flow,
        }),
    }
}

#[derive(Debug)]
struct DeviceBoundProvider {
    profile: DeviceProfile,
}

impl ExternalValueProvider for DeviceBoundProvider {
    fn value(
        &self,
        field: &FieldRef,
        _direction: Direction,
        bit_len: usize,
    ) -> schc_core::Result<Vec<u8>> {
        let value = match field {
            FieldRef::Ipv6("fid-ipv6-deviid") => self.profile.device_iid().copied(),
            FieldRef::Ipv6("fid-ipv6-appiid") => self.profile.application_iid().copied(),
            _ => {
                return Err(SchcError::InvalidResidue(
                    "unsupported external IID field".to_owned(),
                ));
            }
        };
        let Some(value) = value else {
            return Err(SchcError::InvalidResidue(
                "external IID profile value is missing".to_owned(),
            ));
        };
        if bit_len != IID_BITS {
            return Err(SchcError::InvalidResidue(format!(
                "external IID profile requires {IID_BITS} bits, requested {bit_len}"
            )));
        }
        Ok(value.to_vec())
    }
}

fn map_core_error(error: SchcError) -> RuntimeError {
    match error {
        SchcError::UnsupportedRuleNature { nature } if nature == "fragmentation" => {
            RuntimeError::UnsupportedFragmentation(SchcError::UnsupportedRuleNature { nature })
        }
        error => RuntimeError::Core(error),
    }
}
