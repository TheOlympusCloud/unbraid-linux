//! What can go wrong, as the earlier app's exceptions said it: the kind decides what the window shows.

use crate::providers::Field;
use indexmap::IndexMap;

#[derive(thiserror::Error, Debug, Clone)]
pub enum Error {
    /// Credentials were refused; the user must sign in again. `url`: where the user can fix it (a device list, say).
    #[error("{message}")]
    Auth { message: String, url: Option<String> },
    /// A sign-in needs one more answer (a two-factor code, a captcha's characters): see [`Challenge`].
    #[error("{}", .0.message)]
    Challenge(Box<Challenge>),
    /// The sign-in found every device slot taken, and the provider can sign the others out: see [`SlotsFull`].
    #[error("{}", .0.message)]
    SlotsFull(Box<SlotsFull>),
    /// The provider's list was read and no longer has a pinned server: final, so no older copy of it is used instead.
    #[error("{0} is no longer offered. Pick another server")]
    NoLongerOffered(String),
    /// The same of the server a route goes through first, by its provider's own multi-hop: `server` is its name.
    #[error("{message}")]
    EntryGone { message: String, server: String },
    /// A saved server's address is one no server can have ([`crate::addr`]): final too, and the user is told.
    #[error("{0} has a saved address that can't be used. Pick the server again")]
    BadAddress(String),
    /// The route asks for something this account can't do (a protocol it has no sign-in for): final too.
    #[error("{0}")]
    Unsupported(String),
    /// A failure with a message meant for the user ([`crate::redact`] keeps secrets out of it).
    #[error("{0}")]
    Fail(String),
    /// A route can't use its [`crate::model::Route::via`], or waits for the route it goes through first: no fault of its
    /// provider's.
    #[error("{0}")]
    Via(String),
    /// A sign-in that failed, and left a device at the provider that the user has to remove by hand: told even when its
    /// form is closed.
    #[error("{0}")]
    DeviceLeft(String),
    /// An HTTP answer other than 2xx.
    #[error("HTTP {code}")]
    Status { code: u16 },
    /// The network or a file: couldn't reach, read or write.
    #[error("{0}")]
    Io(String),
    /// Input that can't be used (Kotlin's IllegalArgumentException).
    #[error("{0}")]
    Invalid(String),
    /// A state that doesn't allow it (Kotlin's IllegalStateException).
    #[error("{0}")]
    State(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// A sign-in's next question, asked with `field`; the same sign-in is then sent again with the answer and the hidden
/// `keep` values. `image`: a captcha to show.
#[derive(Debug, Clone)]
pub struct Challenge {
    pub message: String,
    pub field: Field,
    pub image: Option<Vec<u8>>,
    pub keep: IndexMap<String, String>,
}

/// A sign-in that would work if every other device were signed out, which the user must agree to first: `confirm` says
/// what it does. The same sign-in then goes through when it is sent again with the hidden `retry` values. `url`: where
/// the user can sign out just one of them.
#[derive(Debug, Clone)]
pub struct SlotsFull {
    pub message: String,
    pub url: String,
    pub confirm: String,
    pub retry: IndexMap<String, String>,
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}
