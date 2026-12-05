//! The closed sets of WebAuthn values, with the PHP twin's wire strings.

use std::fmt;

use serde::{Serialize, Serializer};

macro_rules! wire_enum {
    ($(#[$meta:meta])* $name:ident { $($(#[$variant_meta:meta])* $variant:ident => $value:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[$variant_meta])* $variant),+
        }

        impl $name {
            /// Every value, in the PHP twin's order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The wire string.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $value),+
                }
            }

            /// The value for a wire string (exact match).
            pub fn from_value(value: &str) -> Option<Self> {
                match value {
                    $($value => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }
    };
}

wire_enum!(
    /// Which attestation the relying party asks authenticators for (`attestation` in the
    /// creation options).
    AttestationConveyance {
        /// No attestation.
        None => "none",
        /// An anonymised attestation.
        Indirect => "indirect",
        /// The authenticator's own attestation.
        Direct => "direct",
    }
);

wire_enum!(
    /// Whether the authenticator must verify the user (PIN, biometrics).
    UserVerification {
        /// Must verify; an assertion without UV fails.
        Required => "required",
        /// Should verify.
        Preferred => "preferred",
        /// Should not verify.
        Discouraged => "discouraged",
    }
);

wire_enum!(
    /// Whether the credential must be discoverable (a resident key).
    ResidentKey {
        /// Must be discoverable.
        Required => "required",
        /// Should be discoverable.
        Preferred => "preferred",
        /// Should not be discoverable.
        Discouraged => "discouraged",
    }
);

impl ResidentKey {
    /// The legacy `requireResidentKey` flag: only for `required`.
    pub fn require_resident_key(self) -> bool {
        self == Self::Required
    }
}

wire_enum!(
    /// Which authenticators may take part.
    AuthenticatorAttachment {
        /// Built into the device.
        Platform => "platform",
        /// A roaming authenticator (a security key, a phone).
        CrossPlatform => "cross-platform",
    }
);

wire_enum!(
    /// The ceremony a challenge was issued for.
    CeremonyType {
        /// A registration (`navigator.credentials.create`).
        Registration => "registration",
        /// A sign-in (`navigator.credentials.get`).
        Authentication => "authentication",
    }
);

wire_enum!(
    /// What a sign counter that didn't advance does.
    SignCountPolicy {
        /// Refuse the sign-in.
        Reject => "reject",
        /// Accept it and dispatch [`PasskeySignCountRegressed`](crate::PasskeySignCountRegressed).
        Flag => "flag",
    }
);

wire_enum!(
    /// How much an attestation statement must prove (the trust ladder).
    AttestationTrust {
        /// Record the format, verify nothing.
        Ignore => "ignore",
        /// The statement must verify; a self-attestation or an un-anchored chain is enough.
        SelfAttested => "self",
        /// The statement must verify, through a chain to a configured trust anchor.
        Basic => "basic",
    }
);

wire_enum!(
    /// The attestation type a registration was accepted at.
    AttestationType {
        /// No attestation.
        None => "none",
        /// Signed by the credential key itself.
        SelfAttested => "self",
        /// A batch certificate chain.
        Basic => "basic",
        /// An attestation CA.
        AttCa => "attca",
        /// An anonymisation CA (Apple).
        AnonCa => "anonca",
    }
);

impl AttestationType {
    /// Whether the type rests on a certificate chain.
    pub fn is_chained(self) -> bool {
        matches!(self, Self::Basic | Self::AttCa | Self::AnonCa)
    }
}
