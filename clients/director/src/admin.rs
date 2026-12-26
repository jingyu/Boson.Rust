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

use std::{
    collections::HashMap,
    fmt,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde_json::{json, Map, Value};
use url::Url;

use boson_api::{signature::KeyPair as SignKeyPair, Id};

use crate::{
    base64url, AdminOptions, AdminPlanRef, BlacklistRef, BlacklistUpdate, BlacklistedNode, Device,
    Enrollment, EnrollmentApproval, Error, Feature, FeatureFilter, FeatureUpdate, FederatedHost,
    FederatedNode, FederatedNodeHealth, FederationProposal, NewPayment, NewPlan, NewUser,
    PaginatedResult, Payment, PaymentUpdate, Plan, PlanUpdate, Profile, Result, Sort, Status,
    Subscription, SubscriptionUpdate, UserUpdate,
};

const API_PREFIX: &str = "api/v1/admin";
const ADMIN_TOKEN_LIFETIME_SECS: u64 = 600;
const ADMIN_TOKEN_BACKDATE_SECS: i64 = 60;

pub struct AdminClient {
    client: reqwest::Client,
    base_url: Url,
    options: AdminOptions,
    user_id: Id,
    node_id: Mutex<Option<Id>>,
    closed: AtomicBool,
}

impl fmt::Debug for AdminClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminClient")
            .field("director_url", self.options.director_url())
            .field("user_id", &self.user_id)
            .field("is_closed", &self.is_closed())
            .finish()
    }
}

impl AdminClient {
    pub fn new(options: AdminOptions) -> Result<Self> {
        options.check_completeness()?;
        let user_id = *options
            .user_id()
            .ok_or_else(|| Error::invalid_input("user identity must be set"))?;
        let mut base_url = options.director_url().clone();
        let path = base_url.path().trim_end_matches('/');
        let path = if path.ends_with(API_PREFIX) {
            format!("{path}/")
        } else {
            format!("{path}/{API_PREFIX}/")
        };
        base_url.set_path(&path);
        base_url.set_query(None);
        base_url.set_fragment(None);

        let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
        if options.is_insecure() {
            builder = builder.danger_accept_invalid_certs(true);
        } else if let Some(node_id) = options.node_id() {
            let tls = boson_http::tls::client_config(node_id)
                .map_err(|error| Error::network(format!("TLS setup failed: {error}")))?;
            builder = builder.tls_backend_preconfigured(tls);
        }
        let client = builder.build()?;

        Ok(Self {
            client,
            base_url,
            user_id,
            node_id: Mutex::new(options.node_id().copied()),
            options,
            closed: AtomicBool::new(false),
        })
    }

    /// Signs a bearer token that grants admin access to the given node.
    pub fn issue_access_token(
        user_key: &SignKeyPair,
        node_id: &Id,
        lifetime: Duration,
    ) -> Result<String> {
        if lifetime.is_zero() || lifetime > Duration::from_secs(3600) {
            return Err(Error::invalid_input(
                "An admin access token lives up to an hour",
            ));
        }
        sign_admin_token(
            user_key,
            &Id::from(user_key.public_key()),
            node_id,
            lifetime,
        )
    }

    pub fn options(&self) -> &AdminOptions {
        &self.options
    }

    pub fn get_director_url(&self) -> &Url {
        self.options.director_url()
    }

    pub fn get_user_id(&self) -> &Id {
        &self.user_id
    }

    pub fn user_id(&self) -> &Id {
        &self.user_id
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub async fn get_node_id(&self) -> Result<Id> {
        self.check_open()?;
        self.resolve_node_id().await
    }

    pub async fn get_node_status(&self) -> Result<crate::NodeStatus> {
        self.check_open()?;
        self.get_json("node", &[]).await
    }

    pub async fn add_user(&self, user: &NewUser) -> Result<()> {
        self.check_open()?;
        self.send_empty(Method::POST, "users", &[], Some(user.fields()))
            .await
    }

    pub async fn list_users(&self) -> Result<PaginatedResult<Profile>> {
        self.list_users_page(1, 0, &[]).await
    }

    pub async fn list_users_page(
        &self,
        page: u64,
        page_size: u64,
        sort: &[Sort],
    ) -> Result<PaginatedResult<Profile>> {
        self.check_open()?;
        let query = page_query(page, page_size, sort);
        self.get_json("users", &query).await
    }

    pub async fn get_user(&self, user_id: &Id) -> Result<Option<Profile>> {
        self.check_open()?;
        self.get_optional(&format!("users/{}", user_id.to_base58()))
            .await
    }

    pub async fn update_user(&self, user_id: &Id, update: &UserUpdate) -> Result<()> {
        self.check_open()?;
        if update.is_empty() {
            return Err(Error::invalid_input("Empty user profile"));
        }
        self.send_empty(
            Method::PUT,
            &format!("users/{}", user_id.to_base58()),
            &[],
            Some(update.fields()),
        )
        .await
    }

    pub async fn remove_user(&self, user_id: &Id) -> Result<()> {
        self.check_open()?;
        self.send_empty(
            Method::DELETE,
            &format!("users/{}", user_id.to_base58()),
            &[],
            None,
        )
        .await
    }

    pub async fn add_device(
        &self,
        user_id: &Id,
        device_id: &Id,
        device_name: &str,
        app: &str,
    ) -> Result<()> {
        self.check_open()?;
        self.send_empty(
            Method::POST,
            "devices",
            &[],
            Some(json!({
                "userId": user_id.to_base58(),
                "deviceId": device_id.to_base58(),
                "deviceName": device_name,
                "appName": app,
            })),
        )
        .await
    }

    pub async fn list_devices(&self, user_id: &Id) -> Result<Vec<Device>> {
        self.check_open()?;
        self.get_json(&format!("users/{}/devices", user_id.to_base58()), &[])
            .await
    }

    pub async fn get_device(&self, device_id: &Id) -> Result<Option<Device>> {
        self.check_open()?;
        self.get_optional(&format!("devices/{}", device_id.to_base58()))
            .await
    }

    pub async fn remove_device(&self, device_id: &Id) -> Result<()> {
        self.check_open()?;
        self.send_empty(
            Method::DELETE,
            &format!("devices/{}", device_id.to_base58()),
            &[],
            None,
        )
        .await
    }

    pub async fn create_enrollment(&self) -> Result<Enrollment> {
        self.check_open()?;
        self.send_json(Method::POST, "enrollments", &[], None).await
    }

    pub async fn get_enrollment(&self, request_id: &Id) -> Result<Option<Enrollment>> {
        self.check_open()?;
        self.get_optional(&format!("enrollments/{}", request_id.to_base58()))
            .await
    }

    pub async fn await_enrollment_claim(&self, request_id: &Id) -> Result<Enrollment> {
        self.check_open()?;
        for _ in 0..10 {
            let enrollment: Enrollment = self
                .get_json(
                    &format!("enrollments/{}", request_id.to_base58()),
                    &[("wait".to_owned(), "50".to_owned())],
                )
                .await?;
            if enrollment.state() != "open" {
                return Ok(enrollment);
            }
        }
        Err(Error::invalid_state("The enrollment request is still open"))
    }

    pub async fn approve_enrollment(
        &self,
        request_id: &Id,
        number: i32,
    ) -> Result<EnrollmentApproval> {
        self.check_open()?;
        self.send_json(
            Method::POST,
            &format!("enrollments/{}/approve", request_id.to_base58()),
            &[],
            Some(json!({"number": number})),
        )
        .await
    }

    pub async fn cancel_enrollment(&self, request_id: &Id) -> Result<()> {
        self.check_open()?;
        self.send_empty(
            Method::DELETE,
            &format!("enrollments/{}", request_id.to_base58()),
            &[],
            None,
        )
        .await
    }

    pub async fn add_subscription<P: Into<AdminPlanRef>>(
        &self,
        user_id: &Id,
        plan: P,
        status: Status,
        start_date: u64,
        end_date: u64,
    ) -> Result<Subscription> {
        self.check_open()?;
        let plan = plan.into();
        self.send_json(
            Method::POST,
            "subscriptions",
            &[],
            Some(json!({
                "userId": user_id.to_base58(),
                "plan": plan.value(),
                "status": status.as_str(),
                "startDate": start_date,
                "endDate": end_date,
            })),
        )
        .await
    }

    pub async fn list_subscriptions(&self, user_id: &Id) -> Result<PaginatedResult<Subscription>> {
        self.list_subscriptions_page(user_id, 1, 0).await
    }

    pub async fn list_subscriptions_page(
        &self,
        user_id: &Id,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<Subscription>> {
        self.check_open()?;
        self.get_json(
            &format!("subscriptions/{}", user_id.to_base58()),
            &page_query(page, page_size, &[]),
        )
        .await
    }

    pub async fn get_subscription(&self, subscription_id: u64) -> Result<Option<Subscription>> {
        self.check_open()?;
        self.get_optional(&format!("subscriptions/{subscription_id}"))
            .await
    }

    pub async fn get_active_subscription(&self, user_id: &Id) -> Result<Option<Subscription>> {
        self.check_open()?;
        self.get_optional(&format!("subscriptions/{}/active", user_id.to_base58()))
            .await
    }

    pub async fn update_subscription(
        &self,
        subscription_id: u64,
        update: &SubscriptionUpdate,
    ) -> Result<()> {
        self.check_open()?;
        if update.is_empty() {
            return Err(Error::invalid_input("Empty subscription information"));
        }
        self.send_empty(
            Method::PUT,
            &format!("subscriptions/{subscription_id}"),
            &[],
            Some(update.fields()),
        )
        .await
    }

    pub async fn cancel_subscription(&self, subscription_id: u64) -> Result<()> {
        self.check_open()?;
        self.send_empty(
            Method::DELETE,
            &format!("subscriptions/{subscription_id}"),
            &[],
            None,
        )
        .await
    }

    pub async fn add_payment(&self, payment: &NewPayment) -> Result<Payment> {
        self.check_open()?;
        self.send_json(Method::POST, "payments", &[], Some(payment.fields()))
            .await
    }

    pub async fn list_payments(&self, user_id: &Id) -> Result<PaginatedResult<Payment>> {
        self.list_payments_page(user_id, 1, 0).await
    }

    pub async fn list_payments_page(
        &self,
        user_id: &Id,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<Payment>> {
        self.check_open()?;
        self.get_json(
            &format!("payments/{}", user_id.to_base58()),
            &page_query(page, page_size, &[]),
        )
        .await
    }

    pub async fn get_payment(&self, payment_id: u64) -> Result<Option<Payment>> {
        self.check_open()?;
        self.get_optional(&format!("payments/{payment_id}")).await
    }

    pub async fn update_payment(&self, payment_id: u64, update: &PaymentUpdate) -> Result<()> {
        self.check_open()?;
        self.send_empty(
            Method::PUT,
            &format!("payments/{payment_id}"),
            &[],
            Some(update.fields()),
        )
        .await
    }

    pub async fn cancel_payment(&self, payment_id: u64) -> Result<()> {
        self.check_open()?;
        self.send_empty(Method::DELETE, &format!("payments/{payment_id}"), &[], None)
            .await
    }

    pub async fn add_plan(&self, plan: &NewPlan) -> Result<Plan> {
        self.check_open()?;
        self.send_json(Method::POST, "plans", &[], Some(plan.fields()))
            .await
    }

    pub async fn list_plans(&self) -> Result<Vec<Plan>> {
        self.check_open()?;
        self.get_json("plans", &[]).await
    }

    pub async fn get_plan<P: Into<AdminPlanRef>>(&self, plan: P) -> Result<Option<Plan>> {
        self.check_open()?;
        self.get_optional(&format!("plans/{}", plan.into().path()))
            .await
    }

    pub async fn update_plan<P: Into<AdminPlanRef>>(
        &self,
        plan: P,
        update: &PlanUpdate,
    ) -> Result<()> {
        self.check_open()?;
        if update.is_empty() {
            return Err(Error::invalid_input("Empty plan information"));
        }
        self.send_empty(
            Method::PUT,
            &format!("plans/{}", plan.into().path()),
            &[],
            Some(update.fields()),
        )
        .await
    }

    pub async fn deactivate_plan<P: Into<AdminPlanRef>>(&self, plan: P) -> Result<()> {
        self.check_open()?;
        self.send_empty(
            Method::DELETE,
            &format!("plans/{}", plan.into().path()),
            &[],
            None,
        )
        .await
    }

    pub async fn add_feature<P: Into<AdminPlanRef>>(
        &self,
        plan: P,
        service_id: &str,
        feature: HashMap<String, Value>,
    ) -> Result<Feature> {
        self.check_open()?;
        self.send_json(
            Method::POST,
            "features",
            &[],
            Some(json!({
                "plan": plan.into().value(),
                "serviceId": service_id,
                "feature": feature,
            })),
        )
        .await
    }

    pub async fn list_features(&self) -> Result<Vec<Feature>> {
        self.list_features_filter(&FeatureFilter::new(), &[]).await
    }

    pub async fn list_features_filter(
        &self,
        filter: &FeatureFilter,
        sort: &[Sort],
    ) -> Result<Vec<Feature>> {
        self.check_open()?;
        let mut query = filter.query();
        for sort in sort {
            query.push((
                "orderBy".into(),
                format!(
                    "{}.{}",
                    sort.field(),
                    if sort.ascending() { "asc" } else { "desc" }
                ),
            ));
        }
        self.get_json("features", &query).await
    }

    pub async fn get_feature(&self, feature_id: i32) -> Result<Option<Feature>> {
        self.check_open()?;
        self.get_optional(&format!("features/{feature_id}")).await
    }

    pub async fn update_feature(&self, feature_id: i32, update: &FeatureUpdate) -> Result<()> {
        self.check_open()?;
        self.send_empty(
            Method::PUT,
            &format!("features/{feature_id}"),
            &[],
            Some(update.fields()),
        )
        .await
    }

    pub async fn remove_feature(&self, feature_id: i32) -> Result<()> {
        self.check_open()?;
        self.send_empty(Method::DELETE, &format!("features/{feature_id}"), &[], None)
            .await
    }

    pub async fn add_blacklisted_node(
        &self,
        node_id: &Id,
        reason: Option<&str>,
    ) -> Result<BlacklistedNode> {
        self.check_open()?;
        let mut body = Map::new();
        body.insert("nodeId".into(), Value::String(node_id.to_base58()));
        if let Some(reason) = reason {
            if !reason.is_empty() {
                body.insert("reason".into(), Value::String(reason.to_owned()));
            }
        }
        self.send_json(Method::POST, "blacklist", &[], Some(Value::Object(body)))
            .await
    }

    pub async fn add_blacklisted_host(
        &self,
        host: &str,
        reason: Option<&str>,
    ) -> Result<BlacklistedNode> {
        self.check_open()?;
        let mut body = Map::new();
        body.insert("nodeHost".into(), Value::String(host.to_owned()));
        if let Some(reason) = reason {
            if !reason.is_empty() {
                body.insert("reason".into(), Value::String(reason.to_owned()));
            }
        }
        self.send_json(Method::POST, "blacklist", &[], Some(Value::Object(body)))
            .await
    }

    pub async fn list_blacklisted_nodes(&self) -> Result<PaginatedResult<BlacklistedNode>> {
        self.list_blacklisted_nodes_page(1, 0).await
    }

    pub async fn list_blacklisted_nodes_page(
        &self,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<BlacklistedNode>> {
        self.check_open()?;
        self.get_json("blacklist", &page_query(page, page_size, &[]))
            .await
    }

    pub async fn get_blacklisted_node<R: Into<BlacklistRef>>(
        &self,
        node: R,
    ) -> Result<Option<BlacklistedNode>> {
        self.check_open()?;
        self.get_optional(&format!("blacklist/{}", node.into().path()))
            .await
    }

    pub async fn get_blacklisted_host(&self, host: &str) -> Result<Option<BlacklistedNode>> {
        self.check_open()?;
        self.get_optional(&format!(
            "blacklist/{}",
            BlacklistRef::Host(host.to_owned()).path()
        ))
        .await
    }

    pub async fn update_blacklisted_node<R: Into<BlacklistRef>>(
        &self,
        node: R,
        update: &BlacklistUpdate,
    ) -> Result<()> {
        self.check_open()?;
        self.send_empty(
            Method::PUT,
            &format!("blacklist/{}", node.into().path()),
            &[],
            Some(update.fields()),
        )
        .await
    }

    pub async fn update_blacklisted_host(
        &self,
        host: &str,
        update: &BlacklistUpdate,
    ) -> Result<()> {
        self.update_blacklisted_node(host, update).await
    }

    pub async fn remove_blacklisted_node<R: Into<BlacklistRef>>(&self, node: R) -> Result<()> {
        self.check_open()?;
        self.send_empty(
            Method::DELETE,
            &format!("blacklist/{}", node.into().path()),
            &[],
            None,
        )
        .await
    }

    pub async fn remove_blacklisted_host(&self, host: &str) -> Result<()> {
        self.remove_blacklisted_node(host).await
    }

    // ---- Federation --------------------------------------------------------------------------

    pub async fn list_federated_nodes(&self) -> Result<PaginatedResult<FederatedNode>> {
        self.list_federated_nodes_page(1, 0).await
    }

    pub async fn list_federated_nodes_page(
        &self,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<FederatedNode>> {
        self.check_open()?;
        self.get_json("federation/nodes", &page_query(page, page_size, &[]))
            .await
    }

    pub async fn list_federated_nodes_for(
        &self,
        node_id: &Id,
    ) -> Result<PaginatedResult<FederatedNode>> {
        self.list_federated_nodes_for_page(node_id, 1, 0).await
    }

    pub async fn list_federated_nodes_for_page(
        &self,
        node_id: &Id,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<FederatedNode>> {
        self.check_open()?;
        let mut query = page_query(page, page_size, &[]);
        query.push(("nodeId".into(), node_id.to_base58()));
        self.get_json("federation/nodes", &query).await
    }

    pub async fn get_federated_node(&self, node_id: &Id) -> Result<Option<FederatedNode>> {
        self.check_open()?;
        self.get_optional(&format!("federation/nodes/{}", node_id.to_base58()))
            .await
    }

    pub async fn admit_federated_node(
        &self,
        node_id: &Id,
        note: Option<&str>,
    ) -> Result<FederatedNode> {
        self.update_federated_node(node_id, true, note).await
    }

    pub async fn suspend_federated_node(
        &self,
        node_id: &Id,
        note: Option<&str>,
    ) -> Result<FederatedNode> {
        self.update_federated_node(node_id, false, note).await
    }

    async fn update_federated_node(
        &self,
        node_id: &Id,
        active: bool,
        note: Option<&str>,
    ) -> Result<FederatedNode> {
        self.check_open()?;
        if let Some(note) = note {
            if note.chars().count() > 256 {
                return Err(Error::InvalidRequest(
                    "Note longer than 256 characters".to_owned(),
                ));
            }
        }
        let mut body = Map::new();
        body.insert(
            "state".into(),
            Value::String(if active { "active" } else { "suspended" }.to_owned()),
        );
        if let Some(note) = note {
            body.insert("note".into(), Value::String(note.to_owned()));
        }
        self.send_json(
            Method::PUT,
            &format!("federation/nodes/{}", node_id.to_base58()),
            &[],
            Some(Value::Object(body)),
        )
        .await
    }

    pub async fn remove_federated_node(&self, node_id: &Id) -> Result<()> {
        self.check_open()?;
        self.send_empty(
            Method::DELETE,
            &format!("federation/nodes/{}", node_id.to_base58()),
            &[],
            None,
        )
        .await
    }

    pub async fn get_federated_node_descriptor(&self, node_id: &Id) -> Result<Option<Value>> {
        self.check_open()?;
        self.get_optional_authenticated(&format!(
            "federation/nodes/{}/descriptor",
            node_id.to_base58()
        ))
        .await
    }

    pub async fn list_federated_services(&self, node_id: &Id) -> Result<Vec<Value>> {
        self.check_open()?;
        self.get_json(&format!("federation/services/{}", node_id.to_base58()), &[])
            .await
    }

    pub async fn list_federated_node_health(&self) -> Result<PaginatedResult<FederatedNodeHealth>> {
        self.list_federated_node_health_page(1, 0).await
    }

    pub async fn list_federated_node_health_page(
        &self,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<FederatedNodeHealth>> {
        self.check_open()?;
        self.get_json("federation/health", &page_query(page, page_size, &[]))
            .await
    }

    pub async fn list_federated_node_health_for(
        &self,
        node_id: &Id,
    ) -> Result<PaginatedResult<FederatedNodeHealth>> {
        self.list_federated_node_health_for_page(node_id, 1, 0)
            .await
    }

    pub async fn list_federated_node_health_for_page(
        &self,
        node_id: &Id,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<FederatedNodeHealth>> {
        self.check_open()?;
        let mut query = page_query(page, page_size, &[]);
        query.push(("nodeId".into(), node_id.to_base58()));
        self.get_json("federation/health", &query).await
    }

    pub async fn list_federated_hosts(&self) -> Result<PaginatedResult<FederatedHost>> {
        self.list_federated_hosts_for_page(None, 1, 0).await
    }

    pub async fn list_federated_hosts_page(
        &self,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<FederatedHost>> {
        self.list_federated_hosts_for_page(None, page, page_size)
            .await
    }

    pub async fn list_federated_hosts_for(
        &self,
        host: Option<&str>,
    ) -> Result<PaginatedResult<FederatedHost>> {
        self.list_federated_hosts_for_page(host, 0, 0).await
    }

    pub async fn list_federated_hosts_for_page(
        &self,
        host: Option<&str>,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<FederatedHost>> {
        self.check_open()?;
        let mut query = page_query(page, page_size, &[]);
        if let Some(host) = host.map(str::trim).filter(|host| !host.is_empty()) {
            query.push(("host".into(), host.to_owned()));
        }
        self.get_json("federation/hosts", &query).await
    }

    pub async fn list_federation_proposals(&self) -> Result<PaginatedResult<FederationProposal>> {
        self.list_federation_proposals_page(None, None, 1, 0).await
    }

    pub async fn list_federation_proposals_page(
        &self,
        role: Option<&str>,
        status: Option<&str>,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<FederationProposal>> {
        self.list_federation_proposals_for_page_impl(None, role, status, page, page_size)
            .await
    }

    pub async fn list_federation_proposals_for_page(
        &self,
        node_id: &Id,
        role: Option<&str>,
        status: Option<&str>,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<FederationProposal>> {
        self.list_federation_proposals_for_page_impl(Some(node_id), role, status, page, page_size)
            .await
    }

    async fn list_federation_proposals_for_page_impl(
        &self,
        node_id: Option<&Id>,
        role: Option<&str>,
        status: Option<&str>,
        page: u64,
        page_size: u64,
    ) -> Result<PaginatedResult<FederationProposal>> {
        self.check_open()?;
        let mut query = page_query(page, page_size, &[]);
        if let Some(node_id) = node_id {
            query.push(("nodeId".into(), node_id.to_base58()));
        }
        if let Some(role) = role {
            match role.to_ascii_uppercase().as_str() {
                "OFFER" => query.push(("offer".into(), "true".into())),
                "ANSWER" => query.push(("answer".into(), "true".into())),
                _ => {}
            }
        }
        if let Some(status) = status {
            match status.to_ascii_uppercase().as_str() {
                "PENDING" => {
                    query.push(("status".into(), "created".into()));
                    query.push(("status".into(), "proposed".into()));
                }
                "ACCEPTED" => query.push(("status".into(), "accepted".into())),
                "DECLINED" => query.push(("status".into(), "declined".into())),
                _ => {}
            }
        }
        self.get_json("federation/proposals", &query).await
    }

    pub async fn get_federation_proposal(
        &self,
        proposal_id: u64,
    ) -> Result<Option<FederationProposal>> {
        self.check_open()?;
        self.get_optional(&format!("federation/proposals/{proposal_id}"))
            .await
    }

    pub async fn propose_federation(&self, node_id: &Id) -> Result<FederationProposal> {
        self.propose_federation_with_note(node_id, None).await
    }

    pub async fn propose_federation_with_note(
        &self,
        node_id: &Id,
        note: Option<&str>,
    ) -> Result<FederationProposal> {
        self.check_open()?;
        if let Some(note) = note {
            if note.chars().count() > 256 {
                return Err(Error::InvalidRequest(
                    "Note longer than 256 characters".to_owned(),
                ));
            }
        }
        let mut body = Map::new();
        body.insert("nodeId".into(), Value::String(node_id.to_base58()));
        if let Some(note) = note {
            body.insert("note".into(), Value::String(note.to_owned()));
        }
        self.send_json(
            Method::POST,
            "federation/proposals",
            &[],
            Some(Value::Object(body)),
        )
        .await
    }

    pub async fn accept_federation_proposal(&self, proposal_id: u64) -> Result<FederationProposal> {
        self.answer_federation_proposal(proposal_id, true).await
    }

    pub async fn decline_federation_proposal(
        &self,
        proposal_id: u64,
    ) -> Result<FederationProposal> {
        self.answer_federation_proposal(proposal_id, false).await
    }

    async fn answer_federation_proposal(
        &self,
        proposal_id: u64,
        accept: bool,
    ) -> Result<FederationProposal> {
        self.check_open()?;
        let action = if accept { "accept" } else { "decline" };
        self.send_json(
            Method::POST,
            &format!("federation/proposals/{proposal_id}/{action}"),
            &[],
            None,
        )
        .await
    }

    pub async fn remove_federation_proposal(&self, proposal_id: u64) -> Result<()> {
        self.check_open()?;
        self.send_empty(
            Method::DELETE,
            &format!("federation/proposals/{proposal_id}"),
            &[],
            None,
        )
        .await
    }

    async fn resolve_node_id(&self) -> Result<Id> {
        {
            let cache = self
                .node_id
                .lock()
                .map_err(|_| Error::invalid_state("Admin node ID cache lock poisoned"))?;
            if let Some(node_id) = *cache {
                return Ok(node_id);
            }
        }
        let response = self.client.get(self.url("id")?).send().await?;
        let body: Value = self.decode_json(response).await?;
        let node_id = body
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::malformed("missing 'id'"))?
            .parse::<Id>()
            .map_err(|error| Error::malformed(format!("invalid node id: {error}")))?;
        if let Ok(mut cache) = self.node_id.lock() {
            *cache = Some(node_id);
        }
        Ok(node_id)
    }

    async fn bearer_token(&self) -> Result<String> {
        if let Some(token) = self.options.access_token() {
            return Ok(token.to_owned());
        }
        let key = self
            .options
            .user_key()
            .ok_or_else(|| Error::invalid_state("admin user key is not configured"))?;
        let node_id = self.resolve_node_id().await?;
        sign_admin_token(
            key,
            &self.user_id,
            &node_id,
            Duration::from_secs(ADMIN_TOKEN_LIFETIME_SECS),
        )
    }

    async fn request_raw(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<Value>,
        authenticated: bool,
    ) -> Result<reqwest::Response> {
        self.check_open()?;
        let mut url = self.url(path)?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        let mut request = self.client.request(method, url);
        if authenticated {
            request = request.bearer_auth(self.bearer_token().await?);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        Ok(request.send().await?)
    }

    async fn decode_json<T: DeserializeOwned>(&self, response: reqwest::Response) -> Result<T> {
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(admin_response_error(status.as_u16(), &body));
        }
        if status == StatusCode::NO_CONTENT {
            return serde_json::from_value(Value::Null)
                .map_err(|error| Error::malformed(error.to_string()));
        }
        response
            .json::<T>()
            .await
            .map_err(|error| Error::malformed(error.to_string()))
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(String, String)],
    ) -> Result<T> {
        let response = self
            .request_raw(Method::GET, path, query, None, true)
            .await?;
        self.decode_json(response).await
    }

    async fn get_optional<T: DeserializeOwned>(&self, path: &str) -> Result<Option<T>> {
        let response = self.request_raw(Method::GET, path, &[], None, true).await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        self.decode_json(response).await.map(Some)
    }

    async fn get_optional_authenticated(&self, path: &str) -> Result<Option<Value>> {
        self.get_optional_authenticated_with_query(path, &[]).await
    }

    async fn get_optional_authenticated_with_query(
        &self,
        path: &str,
        query: &[(String, String)],
    ) -> Result<Option<Value>> {
        let response = self
            .request_raw(Method::GET, path, query, None, true)
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        self.decode_json(response).await.map(Some)
    }

    async fn send_json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<Value>,
    ) -> Result<T> {
        let response = self.request_raw(method, path, query, body, true).await?;
        self.decode_json(response).await
    }

    async fn send_empty(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<Value>,
    ) -> Result<()> {
        let response = self.request_raw(method, path, query, body, true).await?;
        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            let body = response.text().await.unwrap_or_default();
            Err(admin_response_error(status.as_u16(), &body))
        }
    }

    fn url(&self, path: &str) -> Result<Url> {
        self.base_url
            .join(path.trim_start_matches('/'))
            .map_err(|error| Error::network(error.to_string()))
    }

    fn check_open(&self) -> Result<()> {
        if self.is_closed() {
            Err(Error::invalid_state("Admin client is closed"))
        } else {
            Ok(())
        }
    }
}

/// Java-compatible name for [`AdminClient`].
pub type DirectorAdmin = AdminClient;

fn page_query(page: u64, page_size: u64, sort: &[Sort]) -> Vec<(String, String)> {
    let mut query = Vec::new();
    if page > 0 {
        query.push(("page".into(), page.to_string()));
    }
    if page_size > 0 {
        query.push(("pageSize".into(), page_size.to_string()));
    }
    for sort in sort {
        query.push((
            "orderBy".into(),
            format!(
                "{}.{}",
                sort.field(),
                if sort.ascending() { "asc" } else { "desc" }
            ),
        ));
    }
    query
}

fn sign_admin_token(
    user_key: &SignKeyPair,
    user_id: &Id,
    node_id: &Id,
    lifetime: Duration,
) -> Result<String> {
    use serde_cbor::Value as Cbor;
    use std::collections::BTreeMap;

    let issuer = Id::from(user_key.public_key());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| Error::invalid_state(format!("System clock error: {error}")))?;
    let issued_at = now.as_secs() as i64 - ADMIN_TOKEN_BACKDATE_SECS;
    let expires_at = now.as_secs() as i64 + lifetime.as_secs() as i64;
    let protected = serde_cbor::to_vec(&BTreeMap::from([(1i64, Cbor::Integer(-8))]))?;
    let claims = BTreeMap::from([
        (1i64, Cbor::Bytes(issuer.as_bytes().to_vec())),
        (2i64, Cbor::Bytes(user_id.as_bytes().to_vec())),
        (3i64, Cbor::Bytes(node_id.as_bytes().to_vec())),
        (4i64, Cbor::Integer(expires_at as i128)),
        (5i64, Cbor::Integer(issued_at as i128)),
        (6i64, Cbor::Integer(issued_at as i128)),
        (7i64, Cbor::Bytes(boson_api::random_array::<16>().to_vec())),
        (9i64, Cbor::Text("api:admin".into())),
    ]);
    let payload = serde_cbor::to_vec(&claims)?;
    let signing_data = serde_cbor::to_vec(&Cbor::Array(vec![
        Cbor::Text("Signature1".into()),
        Cbor::Bytes(protected.clone()),
        Cbor::Bytes(Vec::new()),
        Cbor::Bytes(payload.clone()),
    ]))?;
    let signature = user_key.private_key().sign(&signing_data)?.to_vec();
    let mut token = vec![0xd2];
    token.extend(serde_cbor::to_vec(&Cbor::Array(vec![
        Cbor::Bytes(protected),
        Cbor::Map(BTreeMap::new()),
        Cbor::Bytes(payload),
        Cbor::Bytes(signature),
    ]))?);
    Ok(base64url(&token))
}

fn admin_response_error(status: u16, text: &str) -> Error {
    let message = parse_error_message(text);
    match status {
        400 => Error::InvalidRequest(message),
        401 => Error::Unauthorized(message),
        403 => Error::Forbidden(message),
        404 => Error::NotFound(message),
        406 | 501 => Error::NotEnabled { status, message },
        408 => Error::Server { status, message },
        409 | 412 => Error::Conflict(message),
        428 => Error::PassphraseRequired(message),
        429 => Error::RateLimited(message),
        503 => Error::ServiceBusy(message),
        _ => Error::Server { status, message },
    }
}

fn parse_error_message(text: &str) -> String {
    let trimmed = text.trim();
    let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
        return if trimmed.is_empty() {
            "Director admin request failed".to_owned()
        } else {
            trimmed.to_owned()
        };
    };
    if let Some(message) = value.get("message").and_then(Value::as_str) {
        return message.to_owned();
    }
    if let Some(message) = value.get("error").and_then(Value::as_str) {
        return message.to_owned();
    }
    trimmed.to_owned()
}

#[cfg(test)]
#[path = "unitests/test_admin.rs"]
mod test_admin;
