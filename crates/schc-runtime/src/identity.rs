use thiserror::Error;

/// An opaque textual identifier assigned to an authenticated device.
#[derive(Debug, Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DeviceId(String);

impl DeviceId {
    /// Creates a non-empty device identifier.
    ///
    /// Authentication and credential semantics remain outside the runtime.
    ///
    /// # Errors
    ///
    /// Returns [`DeviceIdError::Empty`] for an empty value.
    pub fn new(value: impl Into<String>) -> Result<Self, DeviceIdError> {
        let value = value.into();
        if value.is_empty() {
            return Err(DeviceIdError::Empty);
        }
        Ok(Self(value))
    }

    /// Returns the textual identifier for runtime lookups.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Error returned when a device identifier is invalid.
#[derive(Debug, Clone, Eq, Error, PartialEq)]
pub enum DeviceIdError {
    /// The identifier is empty.
    #[error("device identifier must not be empty")]
    Empty,
}
