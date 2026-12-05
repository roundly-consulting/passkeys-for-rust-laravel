//! The ceremony data (the PHP DTOs): what the browser sends, what the relying party sends back,
//! and what the challenge store keeps.

mod attestation_object;
mod challenge;
mod client_data;
mod expectation;
mod options;
mod overrides;
mod responses;

pub use attestation_object::AttestationObject;
pub use challenge::ChallengeData;
pub use client_data::ClientData;
pub use expectation::AuthenticationExpectation;
pub use options::{CreationOptions, CredentialDescriptor, RequestOptions};
pub use overrides::{AuthenticationOptionsOverrides, RegistrationOptionsOverrides};
pub use responses::{AuthenticationResponse, RegistrationResponse};
