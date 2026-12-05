//! The package's events, with the PHP twin's names and fields. Each carries the passkey as it was
//! right after the change.

use laravel::event::Event;

use crate::models::Passkey;

/// A passkey was registered.
#[derive(Debug, Clone, Event)]
pub struct PasskeyRegistered {
    /// The new passkey.
    pub passkey: Passkey,
}

/// A passkey signed in.
#[derive(Debug, Clone, Event)]
pub struct PasskeyAuthenticated {
    /// The passkey, with its new counter and last use.
    pub passkey: Passkey,
}

/// A passkey was renamed.
#[derive(Debug, Clone, Event)]
pub struct PasskeyRenamed {
    /// The renamed passkey.
    pub passkey: Passkey,
    /// Its name before.
    pub previous_name: Option<String>,
}

/// A passkey was revoked.
#[derive(Debug, Clone, Event)]
pub struct PasskeyRevoked {
    /// The revoked passkey.
    pub passkey: Passkey,
}

/// A passkey signed in with a counter that didn't advance (a possible clone), under the `flag`
/// policy. The sign-in still succeeded.
#[derive(Debug, Clone, Event)]
pub struct PasskeySignCountRegressed {
    /// The passkey.
    pub passkey: Passkey,
    /// The stored counter.
    pub stored: i64,
    /// The counter the authenticator sent.
    pub received: i64,
}
