use std::fmt;

/// All recoverable errors in ContextGuard.
///
/// `Denied` is special: it means the firewall refused an operation. Front ends
/// must treat it as a security failure and exit non-zero.
#[derive(Debug)]
pub enum CgError {
    /// The firewall refused the operation.
    Denied(String),
    /// User input failed validation.
    InvalidInput(String),
    /// A referenced item does not exist (or is not visible to the caller).
    NotFound(String),
    /// Item already exists or conflicts with existing state.
    Conflict(String),
    /// Identity could not be established.
    Identity(String),
    /// The state file is unreadable. We never overwrite it automatically.
    CorruptState(String),
    /// Not initialized yet (`cg init`).
    NotInitialized(String),
    /// Filesystem or process error.
    Io(String),
}

pub type Result<T> = std::result::Result<T, CgError>;

impl CgError {
    /// Process exit code for this error class. Stable, documented in the README.
    pub fn exit_code(&self) -> i32 {
        match self {
            CgError::Denied(_) => 3,
            CgError::Identity(_) => 4,
            CgError::InvalidInput(_) => 2,
            CgError::NotFound(_) => 5,
            CgError::Conflict(_) => 6,
            CgError::CorruptState(_) => 7,
            CgError::NotInitialized(_) => 8,
            CgError::Io(_) => 1,
        }
    }
}

impl fmt::Display for CgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CgError::Denied(m) => write!(f, "access denied: {m}"),
            CgError::InvalidInput(m) => write!(f, "invalid input: {m}"),
            CgError::NotFound(m) => write!(f, "not found: {m}"),
            CgError::Conflict(m) => write!(f, "conflict: {m}"),
            CgError::Identity(m) => write!(f, "identity error: {m}"),
            CgError::CorruptState(m) => write!(f, "corrupted state: {m}"),
            CgError::NotInitialized(m) => write!(f, "not initialized: {m}"),
            CgError::Io(m) => write!(f, "I/O error: {m}"),
        }
    }
}

impl std::error::Error for CgError {}

impl From<std::io::Error> for CgError {
    fn from(e: std::io::Error) -> Self {
        CgError::Io(e.to_string())
    }
}
