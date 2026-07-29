use std::fmt;
use thiserror::Error;

/// Identifies an external IID value in a profile.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum IidKind {
    /// The Device IID value.
    Device,
    /// The Application IID value.
    Application,
}

/// Error returned when profile bytes do not have the required width.
#[derive(Debug, Clone, Eq, Error, PartialEq)]
pub enum ProfileError {
    /// An IID value was not exactly eight bytes.
    #[error("{iid:?} IID must be exactly 8 bytes, got {actual_bytes}")]
    WrongWidth {
        /// IID kind.
        iid: IidKind,
        /// Supplied byte length.
        actual_bytes: usize,
    },
}

/// Immutable external IID values used by one runtime device.
#[derive(Clone, Eq, PartialEq)]
pub struct DeviceProfile {
    device_iid: Option<[u8; 8]>,
    application_iid: Option<[u8; 8]>,
}

impl DeviceProfile {
    /// Creates a profile from optional exact eight-byte IID values.
    #[must_use]
    pub const fn new(device_iid: Option<[u8; 8]>, application_iid: Option<[u8; 8]>) -> Self {
        Self {
            device_iid,
            application_iid,
        }
    }

    /// Creates a profile from optional byte slices and validates their widths.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::WrongWidth`] when a supplied IID is not eight
    /// bytes long.
    pub fn from_bytes(
        device_iid: Option<&[u8]>,
        application_iid: Option<&[u8]>,
    ) -> Result<Self, ProfileError> {
        Ok(Self {
            device_iid: copy_iid(device_iid, IidKind::Device)?,
            application_iid: copy_iid(application_iid, IidKind::Application)?,
        })
    }

    /// Returns the optional Device IID without exposing mutable storage.
    #[must_use]
    pub const fn device_iid(&self) -> Option<&[u8; 8]> {
        self.device_iid.as_ref()
    }

    /// Returns the optional Application IID without exposing mutable storage.
    #[must_use]
    pub const fn application_iid(&self) -> Option<&[u8; 8]> {
        self.application_iid.as_ref()
    }
}

impl Default for DeviceProfile {
    fn default() -> Self {
        Self::new(None, None)
    }
}

impl fmt::Debug for DeviceProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceProfile")
            .field("device_iid_present", &self.device_iid.is_some())
            .field("application_iid_present", &self.application_iid.is_some())
            .finish()
    }
}

fn copy_iid(value: Option<&[u8]>, iid: IidKind) -> Result<Option<[u8; 8]>, ProfileError> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.len() != 8 {
        return Err(ProfileError::WrongWidth {
            iid,
            actual_bytes: value.len(),
        });
    }
    let mut copied = [0_u8; 8];
    copied.copy_from_slice(value);
    Ok(Some(copied))
}
