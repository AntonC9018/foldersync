use thiserror::Error;

/// Top-level error type for fetch-guard operations.
#[derive(Debug, Error)]
pub enum GuardError {
    /// An action was deliberately refused; the message explains why and what to do.
    #[error("{0}")]
    Refused(String),

    /// A subprocess (typically `git` or an `afterApply` hook) exited non-zero.
    #[error("Failed: {command} exited with {}", code.map_or_else(|| "signal".to_owned(), |c| c.to_string()))]
    CommandFailed {
        command: String,
        code: Option<i32>,
        stderr_tail: Option<String>,
    },

    /// I/O error on local filesystem or spawning a process.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Error communicating with the local T3 server or CLI.
    #[cfg(feature = "t3")]
    #[error("{0}")]
    T3(String),

    /// An internal invariant or environment check failed.
    #[error("Internal error: {0}")]
    Internal(String),

    /// Operation was interrupted by a termination signal (SIGINT/SIGTERM/SIGHUP).
    #[error("interrupted")]
    Interrupted,
}

impl From<review_view::ReviewViewError> for GuardError {
    fn from(err: review_view::ReviewViewError) -> Self {
        match err {
            review_view::ReviewViewError::Refused(msg) => Self::Refused(msg),
            review_view::ReviewViewError::CommandFailed { command, code } => Self::CommandFailed {
                command,
                code,
                stderr_tail: None,
            },
            review_view::ReviewViewError::Io(err) => Self::Io(err),
        }
    }
}

impl GuardError {
    pub fn refused(message: impl Into<String>) -> Self {
        Self::Refused(message.into())
    }

    #[cfg(feature = "t3")]
    pub fn t3(message: impl Into<String>) -> Self {
        Self::T3(message.into())
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }

    /// Short error detail suitable for status fields and per-repo reporting.
    #[must_use]
    pub fn detail(&self) -> String {
        match self {
            Self::Refused(msg) | Self::Internal(msg) => msg.clone(),
            #[cfg(feature = "t3")]
            Self::T3(msg) => msg.clone(),
            Self::Interrupted => "interrupted".to_owned(),
            Self::CommandFailed {
                code, stderr_tail, ..
            } => stderr_tail.clone().unwrap_or_else(|| match code {
                Some(c) => format!("exited with {c}"),
                None => "terminated by signal".to_owned(),
            }),
            Self::Io(err) => err.to_string(),
            Self::Json(err) => err.to_string(),
        }
    }
}
