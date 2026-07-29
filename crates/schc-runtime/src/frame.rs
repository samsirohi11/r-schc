use thiserror::Error;

/// A compressed SCHC frame with exact meaningful bit length.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SchcFrame {
    bytes: Vec<u8>,
    bit_len: usize,
}

impl SchcFrame {
    /// Creates a frame with canonical byte storage and zero padding.
    ///
    /// # Errors
    ///
    /// Returns a [`FrameError`] when the bit length is zero, storage is not
    /// `ceil(bit_len / 8)`, or unused low padding bits are non-zero.
    pub fn new(bytes: Vec<u8>, bit_len: usize) -> Result<Self, FrameError> {
        if bit_len == 0 {
            return Err(FrameError::ZeroBitLength);
        }
        let expected_bytes = bit_len.div_ceil(8);
        if bytes.len() != expected_bytes {
            return Err(FrameError::NonCanonicalStorageLength {
                bit_len,
                expected_bytes,
                actual_bytes: bytes.len(),
            });
        }
        let padding_bits = (8 - (bit_len % 8)) % 8;
        if padding_bits != 0 {
            let mask = (1_u8 << padding_bits) - 1;
            let padding = bytes[bytes.len() - 1] & mask;
            if padding != 0 {
                return Err(FrameError::NonZeroPadding {
                    padding_bits,
                    value: padding,
                });
            }
        }
        Ok(Self { bytes, bit_len })
    }

    /// Returns the encoded bytes, including canonical zero padding if needed.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the exact number of meaningful encoded bits.
    #[must_use]
    pub const fn bit_len(&self) -> usize {
        self.bit_len
    }
}

impl AsRef<[u8]> for SchcFrame {
    fn as_ref(&self) -> &[u8] {
        self.bytes()
    }
}

/// A compressed result with its selected SCHC `RuleID`.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct EncodedResult {
    frame: SchcFrame,
    rule_id: schc_core::RuleId,
}

impl EncodedResult {
    pub(crate) const fn new(frame: SchcFrame, rule_id: schc_core::RuleId) -> Self {
        Self { frame, rule_id }
    }

    /// Returns the exact-bit SCHC frame.
    #[must_use]
    pub const fn frame(&self) -> &SchcFrame {
        &self.frame
    }

    /// Returns the `RuleID` selected during compression.
    #[must_use]
    pub const fn rule_id(&self) -> schc_core::RuleId {
        self.rule_id
    }

    /// Consumes the result and returns the exact-bit frame.
    #[must_use]
    pub fn into_frame(self) -> SchcFrame {
        self.frame
    }
}

/// A decompressed result with its matched SCHC `RuleID`.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct DecodedResult {
    packet: Vec<u8>,
    rule_id: schc_core::RuleId,
}

impl DecodedResult {
    pub(crate) fn new(packet: Vec<u8>, rule_id: schc_core::RuleId) -> Self {
        Self { packet, rule_id }
    }

    /// Returns the reconstructed packet bytes.
    #[must_use]
    pub fn packet(&self) -> &[u8] {
        &self.packet
    }

    /// Returns the `RuleID` matched during decompression.
    #[must_use]
    pub const fn rule_id(&self) -> schc_core::RuleId {
        self.rule_id
    }

    /// Consumes the result and returns the reconstructed packet bytes.
    #[must_use]
    pub fn into_packet(self) -> Vec<u8> {
        self.packet
    }
}

/// Error returned when compressed frame storage is not canonical.
#[derive(Debug, Clone, Eq, Error, PartialEq)]
pub enum FrameError {
    /// A frame must contain at least one meaningful bit.
    #[error("compressed frame must contain at least one meaningful bit")]
    ZeroBitLength,
    /// The byte storage does not equal `ceil(bit_len / 8)`.
    #[error(
        "frame with {bit_len} meaningful bits requires {expected_bytes} bytes, got {actual_bytes}"
    )]
    NonCanonicalStorageLength {
        /// Meaningful bit count.
        bit_len: usize,
        /// Required canonical byte count.
        expected_bytes: usize,
        /// Supplied byte count.
        actual_bytes: usize,
    },
    /// Unused low bits in the final byte are non-zero.
    #[error("frame has {padding_bits} non-zero padding bits with value {value:#04x}")]
    NonZeroPadding {
        /// Number of unused low bits.
        padding_bits: usize,
        /// Value found in the unused bits.
        value: u8,
    },
}
