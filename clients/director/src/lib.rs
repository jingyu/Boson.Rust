// Copyright (c) 2023 -      bosonnetwork.io
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

#![allow(missing_docs)]

mod admin;
mod admin_options;
mod admin_plan_ref;
mod admission_decision;
mod admission_reason;
mod auth_provider;
mod auth_session;
mod avatar;
mod avatar_change;
mod avatar_refresh;
mod blacklist_ref;
mod blacklist_update;
mod blacklisted_node;
mod client;
mod device;
mod device_approval;
mod device_registration;
mod enrollment;
mod enrollment_approval;
mod enrollment_code;
mod error;
mod feature;
mod feature_filter;
mod feature_update;
mod federated_host;
mod federated_node;
mod federated_node_health;
mod federation_outcome;
mod federation_proposal;
mod guest;
mod guest_options;
mod linked_identity;
mod new_payment;
mod new_plan;
mod new_user;
mod node_status;
mod oauth;
mod oauth_options;
mod options;
mod paginated_result;
mod pairing_code;
mod payment;
mod payment_transaction;
mod payment_update;
mod pending_device;
mod pending_enrollment;
mod pending_sign_in;
mod plan;
mod plan_update;
mod profile;
mod profile_update;
mod public_profile;
mod recovery_methods;
mod registration_options;
mod security_event;
mod sign_in_request;
mod sort;
mod subscription;
mod subscription_order;
mod subscription_update;
mod super_node_code;
mod user_plan;
mod user_registration;
mod user_update;

pub use {
    admin::{AdminClient, DirectorAdmin},
    admin_options::AdminOptions,
    admin_plan_ref::AdminPlanRef,
    admission_decision::AdmissionDecision,
    admission_reason::AdmissionReason,
    auth_provider::AuthProvider,
    auth_session::AuthSession,
    avatar::Avatar,
    avatar_change::AvatarChange,
    avatar_refresh::{AvatarRefresh, AvatarRefreshStatus},
    blacklist_ref::BlacklistRef,
    blacklist_update::BlacklistUpdate,
    blacklisted_node::BlacklistedNode,
    client::Client,
    device::Device,
    device_approval::DeviceApproval,
    device_registration::DeviceRegistration,
    enrollment::{Enrollment, EnrollmentRecord, EnrollmentState},
    enrollment_approval::EnrollmentApproval,
    enrollment_code::EnrollmentCode,
    error::{Error, Result},
    feature::Feature,
    feature_filter::FeatureFilter,
    feature_update::FeatureUpdate,
    federated_host::FederatedHost,
    federated_node::{FederatedNode, FederatedNodeState},
    federated_node_health::FederatedNodeHealth,
    federation_outcome::FederationOutcome,
    federation_proposal::{FederationProposal, FederationRole, FederationStatus},
    guest::{DirectorGuest, GuestClient},
    guest_options::GuestOptions,
    linked_identity::LinkedIdentity,
    new_payment::NewPayment,
    new_plan::NewPlan,
    new_user::NewUser,
    node_status::{NodeStatus, Service},
    oauth::{DirectorOAuth, OAuthClient},
    oauth_options::OAuthOptions,
    options::DirectorOptions as Options,
    paginated_result::PaginatedResult,
    pairing_code::PairingCode,
    payment::{Payment, PaymentIntent, PaymentStatus},
    payment_transaction::PaymentTransaction,
    payment_update::PaymentUpdate,
    pending_device::PendingDevice,
    pending_enrollment::PendingEnrollment,
    pending_sign_in::PendingSignIn,
    plan::{Cycle, Plan},
    plan_update::PlanUpdate,
    profile::Profile,
    profile_update::ProfileUpdate,
    public_profile::PublicProfile,
    recovery_methods::RecoveryMethods,
    registration_options::RegistrationOptions,
    security_event::SecurityEvent,
    sign_in_request::SignInRequest,
    sort::Sort,
    subscription::{Status, Subscription},
    subscription_order::SubscriptionOrder,
    subscription_update::SubscriptionUpdate,
    super_node_code::SuperNodeCode,
    user_plan::UserPlan,
    user_registration::UserRegistration,
    user_update::UserUpdate,
};

/// Java-compatible name for [`Client`].
pub type DirectorClient = Client;

#[cfg(test)]
mod unitests {
    mod test_client;
}

pub(crate) fn base64url(bytes: &[u8]) -> String {
    use base64::Engine;

    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn sign_nonce(
    key: &boson_api::signature::PrivateKey,
    nonce: &[u8],
) -> Result<String> {
    Ok(base64url(&key.sign(nonce)?))
}

/// Signs the message that authorizes adding a device: the device id, then the nonce.
pub(crate) fn sign_device_authorization(
    key: &boson_api::signature::PrivateKey,
    device_id: &boson_api::Id,
    nonce: &[u8],
) -> Result<String> {
    let mut message = Vec::with_capacity(boson_api::Id::BYTES + nonce.len());
    message.extend_from_slice(device_id.as_bytes());
    message.extend_from_slice(nonce);
    Ok(base64url(&key.sign(&message)?))
}
