//! Error types for the shared `StatusNotifierItem` tray.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum TrayError {
    #[error("{0}")]
    Refused(String),

    #[error("tray runtime error: {0}")]
    Runtime(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("{0}")]
    ReviewView(#[from] review_view::ReviewViewError),
}

impl TrayError {
    pub fn refused(msg: impl Into<String>) -> Self {
        Self::Refused(msg.into())
    }

    pub fn runtime(msg: impl Into<String>) -> Self {
        Self::Runtime(msg.into())
    }
}
