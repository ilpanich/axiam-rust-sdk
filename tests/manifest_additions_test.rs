//! CONTRACT.md §27.9 "Manifest additions" (contract 1.51, §27.6.1).
//!
//! These run against a small **stateful** fake of the tenant rather than
//! canned responses, because the property that matters — `apply(m)` then
//! `plan(m)` is all `NoChange` (§27.6 rule 6) — only means something when the
//! second read sees what the first write did. The fake keeps the server's
//! rules that the manifest depends on: one assignment per (subject, role,
//! resource), a
//! resource's metadata replaced whole, `{}` for a resource created without
//! any, and a `client_secret` returned by `create` and never again.

#![cfg(feature = "rest")]

mod log_capture;
mod management_support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axiam_sdk::management::manifest::{
    Change, GroupSpec, ManagementManifest, ManagementPlan, Outcome, ResourceSpec, RoleBinding,
    RoleSpec, ServiceAccountSpec, Target, UserSpec,
};
use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use management_support::{TENANT_ID, logged_in_client, logged_in_client_with_timeout};

const NOW: &str = "2026-09-24T00:00:00Z";

// ---------------------------------------------------------------------------
// The fake tenant
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Assignment {
    kind: &'static str, // "users" | "groups" | "service-accounts"
    role: Uuid,
    subject: Uuid,
    resource_id: Option<Uuid>,
    inherit: bool,
    tenant_scope: Option<Vec<Uuid>>,
}

#[derive(Default)]
struct State {
    resources: Vec<Value>,
    roles: Vec<Value>,
    groups: Vec<Value>,
    users: Vec<Value>,
    service_accounts: Vec<Value>,
    assignments: Vec<Assignment>,
    /// Refuse an assign that names this resource, with a 400 — the fault the
    /// binding-update restore is tested against.
    refuse_assign_at: Option<Uuid>,
    /// Refuse an unassign that names this resource, with a 400.
    refuse_unassign_at: Option<Uuid>,
    /// Every unassign finds the assignment already gone: `404` (contract 1.75).
    unassign_already_gone: bool,
    /// With a `404`: a body that is not AXIAM's own.
    not_found_body: Option<String>,
    /// Key assignments on (subject, role) alone, as a server older than AXIAM 1.8.0 did.
    pre_175: bool,
    /// Refuse the next assign with a 400, whatever it names.
    refuse_next_assign: bool,
    /// Answer role writes of this method late. The write itself is applied at once.
    answer_late: Option<&'static str>,
    /// Carry out every unassign, and answer it as a proxy that lost the
    /// server's answer would.
    lose_unassign_answer: bool,
    /// Never answer the assign that follows the one `refuse_next_assign` refused.
    stall_restore: bool,
    refused_one: bool,
    /// Refuse every unassign with this status: nothing is removed.
    refuse_every_unassign: Option<u16>,
}

#[derive(Clone, Default)]
struct Tenant(Arc<Mutex<State>>);

fn page(items: &[Value]) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "items": items, "total": items.len(), "offset": 0, "limit": 200,
    }))
}

fn user_json(id: Uuid, username: &str) -> Value {
    json!({
        "id": id, "tenant_id": TENANT_ID, "username": username,
        "email": format!("{username}@example.com"), "status": "Active", "mfa_enabled": false,
        "email_verified": true, "metadata": {}, "created_at": NOW, "updated_at": NOW,
        "failed_login_attempts": 0, "is_locked": false,
    })
}

fn sa_json(id: Uuid, name: &str, description: Option<&str>) -> Value {
    json!({
        "id": id, "tenant_id": TENANT_ID, "name": name, "description": description,
        "client_id": format!("client-{id}"), "status": "Active",
        "created_at": NOW, "updated_at": NOW,
    })
}

fn id_of(v: &Value) -> Uuid {
    Uuid::parse_str(v["id"].as_str().unwrap()).unwrap()
}

impl Tenant {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    fn seed_resource(&self, name: &str, metadata: Value) -> Uuid {
        let id = Uuid::new_v4();
        self.state().resources.push(json!({
            "id": id, "tenant_id": TENANT_ID, "name": name, "resource_type": "site",
            "parent_id": null, "metadata": metadata, "created_at": NOW, "updated_at": NOW,
        }));
        id
    }

    fn seed_role(&self, name: &str, is_global: bool) -> Uuid {
        let id = Uuid::new_v4();
        self.state().roles.push(json!({
            "id": id, "tenant_id": TENANT_ID, "name": name, "description": name,
            "is_global": is_global, "created_at": NOW, "updated_at": NOW,
        }));
        id
    }

    fn seed_user(&self, username: &str) -> Uuid {
        let id = Uuid::new_v4();
        self.state().users.push(user_json(id, username));
        id
    }

    fn seed_service_account(&self, name: &str) -> Uuid {
        let id = Uuid::new_v4();
        self.state().service_accounts.push(sa_json(id, name, None));
        id
    }

    fn seed_assignment(&self, a: Assignment) {
        self.state().assignments.push(a);
    }

    fn assignment_json(&self, s: &State, a: &Assignment) -> Value {
        let (field, subject) = match a.kind {
            "users" => (
                "user",
                s.users.iter().find(|u| id_of(u) == a.subject).cloned(),
            ),
            "groups" => (
                "group",
                s.groups.iter().find(|g| id_of(g) == a.subject).cloned(),
            ),
            _ => (
                "service_account",
                s.service_accounts
                    .iter()
                    .find(|x| id_of(x) == a.subject)
                    .cloned(),
            ),
        };
        let mut v = json!({
            field: subject.unwrap(), "resource_id": a.resource_id, "inherit": a.inherit,
        });
        if let Some(scope) = &a.tenant_scope {
            v["tenant_scope"] = json!(scope);
        }
        v
    }
}

impl Respond for Tenant {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let segments: Vec<&str> = req
            .url
            .path()
            .trim_start_matches("/api/v1/")
            .split('/')
            .collect();
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let method = req.method.as_str();
        let mut s = self.state();
        let late = match s.answer_late {
            Some(m) if m == method && segments.first() == Some(&"roles") => {
                Duration::from_millis(500)
            }
            _ => Duration::ZERO,
        };
        let answer = match (method, segments.as_slice()) {
            ("GET", ["resources"]) => page(&s.resources),
            ("GET", ["resources", _, "scopes"]) => {
                ResponseTemplate::new(200).set_body_json(json!([]))
            }
            ("POST", ["resources"]) => {
                let id = Uuid::new_v4();
                let v = json!({
                    "id": id, "tenant_id": TENANT_ID, "name": body["name"],
                    "resource_type": body["resource_type"], "parent_id": body["parent_id"],
                    // The server stores `{}` for a resource created without any.
                    "metadata": if body["metadata"].is_null() { json!({}) } else { body["metadata"].clone() },
                    "created_at": NOW, "updated_at": NOW,
                });
                s.resources.push(v.clone());
                ResponseTemplate::new(201).set_body_json(v)
            }
            ("PUT", ["resources", id]) => {
                let id = Uuid::parse_str(id).unwrap();
                let r = s.resources.iter_mut().find(|r| id_of(r) == id).unwrap();
                // An update carrying metadata replaces the whole object.
                for field in ["metadata", "resource_type"] {
                    if !body[field].is_null() {
                        r[field] = body[field].clone();
                    }
                }
                ResponseTemplate::new(200).set_body_json(r.clone())
            }
            ("GET", ["permissions"]) => page(&[]),
            ("GET", ["roles"]) => page(&s.roles),
            ("POST", ["roles"]) => {
                let id = Uuid::new_v4();
                let v = json!({
                    "id": id, "tenant_id": TENANT_ID, "name": body["name"],
                    "description": body["description"], "is_global": body["is_global"],
                    "created_at": NOW, "updated_at": NOW,
                });
                s.roles.push(v.clone());
                ResponseTemplate::new(201).set_body_json(v)
            }
            ("GET", ["roles", _, "permissions"]) => {
                ResponseTemplate::new(200).set_body_json(json!([]))
            }
            ("GET", ["roles", role, kind]) => {
                let role = Uuid::parse_str(role).unwrap();
                let rows: Vec<Value> = s
                    .assignments
                    .iter()
                    .filter(|a| a.role == role && a.kind == *kind)
                    .map(|a| self.assignment_json(&s, a))
                    .collect();
                ResponseTemplate::new(200).set_body_json(rows)
            }
            ("POST", ["roles", role, kind]) => {
                let role = Uuid::parse_str(role).unwrap();
                let subject_field = match *kind {
                    "users" => "user_id",
                    "groups" => "group_id",
                    _ => "service_account_id",
                };
                let subject = Uuid::parse_str(body[subject_field].as_str().unwrap()).unwrap();
                let resource_id = body["resource_id"]
                    .as_str()
                    .map(|r| Uuid::parse_str(r).unwrap());
                if s.stall_restore && s.refused_one {
                    return ResponseTemplate::new(204).set_delay(Duration::from_secs(60));
                }
                if std::mem::take(&mut s.refuse_next_assign) {
                    s.refused_one = true;
                    return ResponseTemplate::new(400)
                        .set_body_string("refused once")
                        .set_delay(late);
                }
                if resource_id.is_some() && resource_id == s.refuse_assign_at {
                    return ResponseTemplate::new(400)
                        .set_body_string("resource refuses this assignment");
                }
                // One assignment per (subject, role, resource); before 1.75,
                // per (subject, role).
                if s.assignments.iter().any(|a| {
                    a.role == role
                        && a.subject == subject
                        && (s.pre_175 || a.resource_id == resource_id)
                }) {
                    return ResponseTemplate::new(409).set_body_string("already assigned");
                }
                let kind = match *kind {
                    "users" => "users",
                    "groups" => "groups",
                    _ => "service-accounts",
                };
                s.assignments.push(Assignment {
                    kind,
                    role,
                    subject,
                    resource_id,
                    inherit: body["inherit"].as_bool().unwrap_or(true),
                    tenant_scope: body["tenant_scope"].as_array().map(|a| {
                        a.iter()
                            .map(|t| Uuid::parse_str(t.as_str().unwrap()).unwrap())
                            .collect()
                    }),
                });
                ResponseTemplate::new(204)
            }
            ("DELETE", ["roles", role, _kind, subject]) => {
                let role = Uuid::parse_str(role).unwrap();
                let subject = Uuid::parse_str(subject).unwrap();
                let resource = req
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "resource_id")
                    .map(|(_, v)| Uuid::parse_str(&v).unwrap());
                if resource.is_some() && resource == s.refuse_unassign_at {
                    return ResponseTemplate::new(400).set_body_string("unassign refused");
                }
                let before = s.assignments.len();
                if s.refuse_every_unassign.is_none() {
                    s.assignments.retain(|a| {
                        !(a.role == role && a.subject == subject && a.resource_id == resource)
                    });
                }
                if let Some(status) = s.refuse_every_unassign {
                    ResponseTemplate::new(status).set_body_string("unassign refused")
                } else if s.lose_unassign_answer {
                    ResponseTemplate::new(502).set_body_string("bad gateway")
                } else if s.assignments.len() == before || s.unassign_already_gone {
                    ResponseTemplate::new(404).set_body_string(
                        s.not_found_body
                            .clone()
                            .unwrap_or_else(|| r#"{"error":"not_found","message":"gone"}"#.into()),
                    )
                } else {
                    ResponseTemplate::new(204)
                }
            }
            ("GET", ["groups"]) => page(&s.groups),
            ("GET", ["groups", _, "members"]) => page(&[]),
            ("POST", ["groups"]) => {
                let id = Uuid::new_v4();
                let v = json!({
                    "id": id, "tenant_id": TENANT_ID, "name": body["name"],
                    "description": body["description"], "metadata": {},
                    "created_at": NOW, "updated_at": NOW,
                });
                s.groups.push(v.clone());
                ResponseTemplate::new(201).set_body_json(v)
            }
            ("GET", ["users"]) => page(&s.users),
            ("POST", ["users"]) => {
                let v = user_json(Uuid::new_v4(), body["username"].as_str().unwrap());
                s.users.push(v.clone());
                ResponseTemplate::new(201).set_body_json(v)
            }
            ("GET", ["service-accounts"]) => page(&s.service_accounts),
            ("POST", ["service-accounts"]) => {
                let id = Uuid::new_v4();
                let v = sa_json(
                    id,
                    body["name"].as_str().unwrap(),
                    body["description"].as_str(),
                );
                s.service_accounts.push(v.clone());
                let mut created = v;
                // Returned here, and by nothing else.
                created["client_secret"] = json!(format!("secret-of-{id}"));
                ResponseTemplate::new(201).set_body_json(created)
            }
            ("PUT", ["service-accounts", id]) => {
                let id = Uuid::parse_str(id).unwrap();
                let a = s
                    .service_accounts
                    .iter_mut()
                    .find(|a| id_of(a) == id)
                    .unwrap();
                if !body["description"].is_null() {
                    a["description"] = body["description"].clone();
                }
                ResponseTemplate::new(200).set_body_json(a.clone())
            }
            _ => ResponseTemplate::new(599)
                .set_body_string(format!("fake: unhandled {method} {}", req.url.path())),
        };
        answer.set_delay(late)
    }
}

async fn tenant_server() -> (MockServer, Tenant, axiam_sdk::client::AxiamClient) {
    let server = MockServer::start().await;
    let client = logged_in_client(&server).await;
    let tenant = Tenant::default();
    Mock::given(any())
        .respond_with(tenant.clone())
        .with_priority(u8::MAX)
        .mount(&server)
        .await;
    (server, tenant, client)
}

/// Manifest-issued requests, in order, excluding the harness login and JWKS.
async fn writes(server: &MockServer) -> Vec<Request> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.method.as_str() != "GET")
        .filter(|r| !r.url.path().starts_with("/api/v1/auth/"))
        .collect()
}

async fn requests_since(server: &MockServer, mark: usize) -> Vec<Request> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .skip(mark)
        .collect()
}

async fn mark(server: &MockServer) -> usize {
    server.received_requests().await.unwrap_or_default().len()
}

fn body(r: &Request) -> Value {
    serde_json::from_slice(&r.body).unwrap()
}

fn keys(v: &Value) -> Vec<String> {
    let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
    k.sort();
    k
}

// ---------------------------------------------------------------------------
// §27.6.1 item 1 — metadata
// ---------------------------------------------------------------------------

/// `metadata` round-trips: apply, then plan, is all `NoChange`; changing one
/// key is an `Update` whose body carries the **whole** object.
#[tokio::test]
async fn metadata_round_trips_and_an_update_sends_the_whole_object() {
    let (server, _tenant, client) = tenant_server().await;
    let first = json!({ "region": "eu", "floor": 3 });
    let manifest = ManagementManifest::new()
        .with_resource(ResourceSpec::new("site", "site-1", "site").with_metadata(first.clone()));

    let report = client.manifest().apply(&manifest).await.unwrap();
    assert!(report.is_complete(), "{:?}", report.failure());
    let created = writes(&server).await;
    assert_eq!(body(&created[0])["metadata"], first, "sent on Create");
    assert!(
        client
            .manifest()
            .plan(&manifest)
            .await
            .unwrap()
            .is_converged(),
        "§27.6 rule 6"
    );

    let second = json!({ "region": "eu", "floor": 4 });
    let changed = ManagementManifest::new()
        .with_resource(ResourceSpec::new("site", "site-1", "site").with_metadata(second.clone()));
    let plan = client.manifest().plan(&changed).await.unwrap();
    assert_eq!(plan.actions[0].change, Change::Update);

    let at = mark(&server).await;
    client.manifest().apply(&changed).await.unwrap();
    let update = requests_since(&server, at)
        .await
        .into_iter()
        .find(|r| r.method.as_str() == "PUT")
        .expect("an update");
    let sent = body(&update);
    assert_eq!(
        keys(&sent),
        vec!["metadata"],
        "sparse: only the drifted field"
    );
    assert_eq!(sent["metadata"], second, "the whole object, never a merge");
    assert!(
        client
            .manifest()
            .plan(&changed)
            .await
            .unwrap()
            .is_converged()
    );
}

/// A stated `{}` equals what the server stores for none; an unstated metadata
/// is silent whatever the server holds (§27.6 rule 3).
#[tokio::test]
async fn an_empty_or_unstated_metadata_is_not_drift() {
    let (_server, tenant, client) = tenant_server().await;
    tenant.seed_resource("bare", json!({}));
    tenant.seed_resource("rich", json!({ "hand": "made" }));

    let plan = client
        .manifest()
        .plan(
            &ManagementManifest::new()
                .with_resource(ResourceSpec::new("a", "bare", "site").with_metadata(json!({})))
                .with_resource(ResourceSpec::new("b", "rich", "site")),
        )
        .await
        .unwrap();
    assert!(
        plan.is_converged(),
        "a stated {{}} and an unstated metadata are not drift"
    );
}

// ---------------------------------------------------------------------------
// §27.6.1 item 2 — two-shape bindings
// ---------------------------------------------------------------------------

/// A resource-scoped binding with `inherit: false` sends `resource_id` and
/// `inherit: false`; the same binding inheriting sends **no** `inherit` key.
#[tokio::test]
async fn a_scoped_binding_sends_inherit_only_when_false() {
    let (server, _tenant, client) = tenant_server().await;
    let manifest = ManagementManifest::new()
        .with_resource(ResourceSpec::new("site", "site-1", "site"))
        .with_role(RoleSpec::new("resident", "Resident", "Lives here"))
        .with_role(RoleSpec::new("guest", "Guest", "Visits"))
        .with_group(
            GroupSpec::new("g", "Residents", "All residents").with_roles([
                RoleBinding::at_only("resident", "site"),
                RoleBinding::at("guest", "site"),
            ]),
        );

    let report = client.manifest().apply(&manifest).await.unwrap();
    assert!(report.is_complete(), "{:?}", report.failure());

    let assigns: Vec<Value> = writes(&server)
        .await
        .iter()
        .filter(|r| r.url.path().ends_with("/groups") && r.url.path().starts_with("/api/v1/roles/"))
        .map(body)
        .collect();
    assert_eq!(assigns.len(), 2);
    assert_eq!(assigns[0]["inherit"], json!(false));
    assert!(assigns[0]["resource_id"].is_string());
    assert_eq!(
        keys(&assigns[1]),
        vec!["group_id", "resource_id"],
        "an inheriting binding carries no inherit key"
    );
    assert!(
        client
            .manifest()
            .plan(&manifest)
            .await
            .unwrap()
            .is_converged()
    );
}

/// A concierge at `site-1` whom the manifest moves to `site-2`.
struct Move {
    server: MockServer,
    tenant: Tenant,
    client: axiam_sdk::client::AxiamClient,
    old_site: Uuid,
    new_site: Uuid,
    role: Uuid,
    scope: Uuid,
    manifest: ManagementManifest,
}

async fn a_move() -> Move {
    let (server, tenant, client) = tenant_server().await;
    let old_site = tenant.seed_resource("site-1", json!({}));
    let new_site = tenant.seed_resource("site-2", json!({}));
    let role = tenant.seed_role("Concierge", false);
    let user = tenant.seed_user("ann");
    let scope = Uuid::new_v4();
    tenant.seed_assignment(Assignment {
        kind: "users",
        role,
        subject: user,
        resource_id: Some(old_site),
        inherit: false,
        tenant_scope: Some(vec![scope]),
    });
    let manifest = ManagementManifest::new()
        .with_resource(ResourceSpec::new("s1", "site-1", "site"))
        .with_resource(ResourceSpec::new("s2", "site-2", "site"))
        .with_role(RoleSpec::new("concierge", "Concierge", "Concierge"))
        .with_user(
            UserSpec::new("ann", "ann", "ann@example.com")
                .with_roles([RoleBinding::at_only("concierge", "s2")]),
        );
    Move {
        server,
        tenant,
        client,
        old_site,
        new_site,
        role,
        scope,
        manifest,
    }
}

fn bindings(plan: &ManagementPlan) -> Vec<Change> {
    plan.actions
        .iter()
        .filter(|a| {
            matches!(
                a.target,
                Target::UserRole | Target::GroupRole | Target::ServiceAccountRole
            )
        })
        .map(|a| a.change)
        .collect()
}

async fn writes_since(server: &MockServer, mark: usize) -> Vec<Request> {
    requests_since(server, mark)
        .await
        .into_iter()
        .filter(|r| r.method.as_str() != "GET")
        .collect()
}

/// Moving a role is a `Create` and a `Remove`, assigned before it is taken
/// away, and the new assignment keeps the `tenant_scope`.
#[tokio::test]
async fn a_moved_binding_assigns_before_it_unassigns_and_keeps_tenant_scope() {
    let m = a_move().await;
    let at = mark(&m.server).await;
    let plan = m.client.manifest().plan(&m.manifest).await.unwrap();
    assert!(
        writes_since(&m.server, at).await.is_empty(),
        "plan reads only"
    );
    assert_eq!(bindings(&plan), vec![Change::Create, Change::Remove]);
    let summaries: Vec<&str> = plan
        .changes()
        .map(|a| a.summary.as_str())
        .filter(|s| s.contains("concierge"))
        .collect();
    assert!(summaries[0].contains("\"s2\"") && summaries[0].contains(&m.scope.to_string()));
    assert!(summaries[1].contains("\"ann\"") && summaries[1].contains("\"s1\""));

    let at = mark(&m.server).await;
    let report = m.client.manifest().apply(&m.manifest).await.unwrap();
    assert!(report.is_complete(), "{:?}", report.failure());
    assert_eq!(report.steps.last().unwrap().1, Outcome::Removed);
    let sent = writes_since(&m.server, at).await;
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].method.as_str(), "POST", "assign first");
    assert_eq!(body(&sent[0])["tenant_scope"], json!([m.scope]));
    assert_eq!(sent[1].method.as_str(), "DELETE", "then unassign");
    assert!(
        sent[1]
            .url
            .query()
            .unwrap_or("")
            .contains(&m.old_site.to_string())
    );
    let again = m.client.manifest().plan(&m.manifest).await.unwrap();
    assert!(again.is_converged(), "{:?}", again.actions);
}

/// A refused assign leaves the subject as it was: nothing is unassigned.
#[tokio::test]
async fn a_refused_assign_unassigns_nothing() {
    let m = a_move().await;
    m.tenant.state().refuse_assign_at = Some(m.new_site);
    let at = mark(&m.server).await;
    let report = m.client.manifest().apply(&m.manifest).await.unwrap();
    assert!(!report.is_complete());
    assert_eq!(writes_since(&m.server, at).await.len(), 1);
    assert_eq!(
        m.tenant.state().assignments[0].resource_id,
        Some(m.old_site)
    );
}

/// A refused unassign stops the run; the outcome says what remains, and no
/// compensating unassign follows.
#[tokio::test]
async fn a_refused_unassign_leaves_both_and_says_so() {
    let m = a_move().await;
    m.tenant.state().refuse_unassign_at = Some(m.old_site);
    let at = mark(&m.server).await;
    let report = m.client.manifest().apply(&m.manifest).await.unwrap();
    let Outcome::Failed(message) = &report.steps.last().unwrap().1 else {
        panic!("expected a failed remove: {:?}", report.steps);
    };
    assert!(message.contains("remains"), "{message}");
    assert_eq!(writes_since(&m.server, at).await.len(), 2);
    assert_eq!(m.tenant.state().assignments.len(), 2);
}

/// A server older than AXIAM 1.8.0 refuses the second scope: nothing changes, and the
/// error says what is needed.
#[tokio::test]
async fn an_older_server_refuses_a_move_and_keeps_the_old_assignment() {
    let m = a_move().await;
    m.tenant.state().pre_175 = true;
    let report = m.client.manifest().apply(&m.manifest).await.unwrap();
    let failure = format!("{:?}", report.failure());
    assert!(failure.contains("AXIAM 1.8.0 or later"), "{failure}");
    let state = m.tenant.state();
    assert_eq!(state.assignments.len(), 1);
    assert_eq!(state.assignments[0].resource_id, Some(m.old_site));
    assert_eq!(state.assignments[0].role, m.role);
}

/// A changed `inherit` on one of two scopes is one `Update` and one
/// `NoChange`; a failed re-assignment restores the previous binding.
#[tokio::test]
async fn a_changed_inherit_updates_that_scope_only_and_restores_on_failure() {
    let m = a_move().await;
    let user = m.tenant.state().assignments[0].subject;
    m.tenant.seed_assignment(Assignment {
        kind: "users",
        role: m.role,
        subject: user,
        resource_id: Some(m.new_site),
        inherit: true,
        tenant_scope: None,
    });
    let manifest = ManagementManifest::new()
        .with_resource(ResourceSpec::new("s1", "site-1", "site"))
        .with_resource(ResourceSpec::new("s2", "site-2", "site"))
        .with_role(RoleSpec::new("concierge", "Concierge", "Concierge"))
        .with_user(UserSpec::new("ann", "ann", "ann@example.com").with_roles([
            RoleBinding::at("concierge", "s1"),
            RoleBinding::at("concierge", "s2"),
        ]));
    let plan = m.client.manifest().plan(&manifest).await.unwrap();
    assert_eq!(bindings(&plan), vec![Change::Update, Change::NoChange]);

    m.tenant.state().refuse_assign_at = Some(m.old_site);
    let report = m.client.manifest().apply(&manifest).await.unwrap();
    let outcome = report
        .steps
        .iter()
        .find(|(a, _)| a.change == Change::Update)
        .map(|(_, o)| o);
    // The fake refuses the restore too: both results are on the report.
    match outcome {
        Some(Outcome::BindingUpdateFailed { error, restore }) => {
            assert!(error.contains("refuses"), "{error}");
            assert!(restore.is_err());
        }
        other => panic!("expected BindingUpdateFailed, got {other:?}"),
    }
}

/// Contract 1.76: when the assign and the restore both fail, with different
/// errors, the report carries each in its own place.
#[tokio::test]
async fn a_failed_restore_never_takes_the_place_of_the_assigns_error() {
    let m = a_move().await;
    {
        let mut state = m.tenant.state();
        state.refuse_next_assign = true;
        state.refuse_assign_at = Some(m.old_site);
    }
    let report = m.client.manifest().apply(&flipped()).await.unwrap();
    let Outcome::BindingUpdateFailed { error, restore } = &report.steps.last().unwrap().1 else {
        panic!("{:?}", report.steps);
    };
    let restore = restore.as_ref().expect_err("the restore failed");
    assert!(error.contains("refused once"), "{error}");
    assert!(!error.contains("resource refuses"), "{error}");
    assert!(restore.contains("resource refuses"), "{restore}");
    assert!(!restore.contains("refused once"), "{restore}");
}

/// A server that never answers the restore holds the caller no longer than the
/// request deadline.
#[tokio::test]
async fn a_restore_that_is_never_answered_ends_at_the_request_deadline() {
    let server = MockServer::start().await;
    let client = logged_in_client_with_timeout(&server, Duration::from_millis(500)).await;
    let tenant = Tenant::default();
    Mock::given(any())
        .respond_with(tenant.clone())
        .with_priority(u8::MAX)
        .mount(&server)
        .await;
    let site = tenant.seed_resource("site-1", json!({}));
    let role = tenant.seed_role("Concierge", false);
    let user = tenant.seed_user("ann");
    tenant.seed_assignment(Assignment {
        kind: "users",
        role,
        subject: user,
        resource_id: Some(site),
        inherit: false,
        tenant_scope: None,
    });
    {
        let mut state = tenant.state();
        state.refuse_next_assign = true;
        state.stall_restore = true;
    }

    let manifest = flipped();
    let report = tokio::time::timeout(Duration::from_secs(20), client.manifest().apply(&manifest))
        .await
        .expect("released by the request deadline")
        .unwrap();

    assert!(
        matches!(
            &report.steps.last().unwrap().1,
            Outcome::BindingUpdateFailed {
                restore: Err(_),
                ..
            }
        ),
        "{:?}",
        report.steps
    );
}

// ---- §27.6.1: a caller that stops waiting during a rebind ------------------

/// Applies `flipped()`, drops the apply once the server has received a write of
/// `method`, and returns what the subject holds once the writes have settled.
async fn dropped_during(method: &'static str, refuse: bool) -> Vec<bool> {
    let m = a_move().await;
    {
        let mut s = m.tenant.state();
        s.assignments[0].inherit = false;
        s.refuse_next_assign = refuse;
        s.answer_late = Some(method);
    }
    let at = mark(&m.server).await;
    let client = m.client.clone();
    let apply = tokio::spawn(async move { client.manifest().apply(&flipped()).await });
    while writes_since(&m.server, at)
        .await
        .iter()
        .all(|r| r.method.as_str() != method)
    {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    apply.abort();
    assert!(apply.await.unwrap_err().is_cancelled());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    m.tenant
        .state()
        .assignments
        .iter()
        .map(|a| a.inherit)
        .collect()
}

#[tokio::test]
async fn a_rebind_dropped_after_the_removal_still_assigns() {
    assert_eq!(dropped_during("DELETE", false).await, vec![true]);
}

#[tokio::test]
async fn a_rebind_dropped_before_a_refused_assign_still_restores() {
    assert_eq!(dropped_during("POST", true).await, vec![false]);
}

/// Each subject kind, cancelled while the unassign and while the assign is
/// held: the subject ends with one binding, on the same resource and
/// `tenant_scope`, with the new `inherit`.
#[tokio::test]
async fn a_dropped_rebind_finishes_for_every_subject_kind() {
    for kind in ["users", "groups", "service-accounts"] {
        for held in ["DELETE", "POST"] {
            let (client, tenant, server, site, scope) = a_binding_of(kind).await;
            tenant.state().answer_late = Some(held);
            drop_apply_once_sent(&client, &server, binding_manifest(kind), held).await;
            let state = tenant.state();
            assert_eq!(state.assignments.len(), 1, "{kind} {held}");
            let held_now = &state.assignments[0];
            assert!(held_now.inherit, "{kind} {held}");
            assert_eq!(held_now.resource_id, Some(site), "{kind} {held}");
            assert_eq!(held_now.tenant_scope, Some(vec![scope]), "{kind} {held}");
        }
    }
}

/// Cancelled while the unassign is held, and its answer never comes: the
/// server may have carried it out, so the previous binding is assigned again.
#[tokio::test]
async fn a_dropped_rebind_restores_when_the_unassign_is_never_answered() {
    for kind in ["users", "groups", "service-accounts"] {
        let (client, tenant, server, site, scope) = a_binding_of(kind).await;
        {
            let mut state = tenant.state();
            state.answer_late = Some("DELETE");
            state.lose_unassign_answer = true;
        }
        drop_apply_once_sent(&client, &server, binding_manifest(kind), "DELETE").await;
        let state = tenant.state();
        assert_eq!(state.assignments.len(), 1, "{kind}: the role is held");
        assert!(!state.assignments[0].inherit, "{kind}: as before");
        assert_eq!(state.assignments[0].resource_id, Some(site));
        assert_eq!(state.assignments[0].tenant_scope, Some(vec![scope]));
    }
}

/// Without a cancellation the same lost answer is a failed step, with no
/// restore (§27.6.1, "a removal whose answer never came").
#[tokio::test]
async fn a_lost_unassign_answer_without_a_cancellation_restores_nothing() {
    let (client, tenant, server, _, _) = a_binding_of("users").await;
    tenant.state().lose_unassign_answer = true;
    let at = mark(&server).await;
    let report = client
        .manifest()
        .apply(&binding_manifest("users"))
        .await
        .unwrap();
    assert!(!report.is_complete());
    assert_eq!(writes_since(&server, at).await.len(), 1);
}

type Binding = (
    axiam_sdk::client::AxiamClient,
    Tenant,
    MockServer,
    Uuid,
    Uuid,
);

/// One subject of `kind` holding the role on one site, `inherit: false`.
async fn a_binding_of(kind: &'static str) -> Binding {
    let (server, tenant, client) = tenant_server().await;
    let site = tenant.seed_resource("site-1", json!({}));
    let role = tenant.seed_role("Concierge", false);
    let scope = Uuid::new_v4();
    let subject = match kind {
        "users" => tenant.seed_user("ann"),
        "service-accounts" => tenant.seed_service_account("gate"),
        _ => {
            let id = Uuid::new_v4();
            tenant.state().groups.push(json!({
                "id": id, "tenant_id": TENANT_ID, "name": "Staff", "description": "Staff",
                "metadata": {}, "created_at": NOW, "updated_at": NOW,
            }));
            id
        }
    };
    tenant.seed_assignment(Assignment {
        kind,
        role,
        subject,
        resource_id: Some(site),
        inherit: false,
        tenant_scope: Some(vec![scope]),
    });
    (client, tenant, server, site, scope)
}

/// The manifest that flips `inherit` on [`a_binding_of`]'s assignment.
fn binding_manifest(kind: &str) -> ManagementManifest {
    let manifest = ManagementManifest::new()
        .with_resource(ResourceSpec::new("s1", "site-1", "site"))
        .with_role(RoleSpec::new("concierge", "Concierge", "Concierge"));
    let binding = [RoleBinding::at("concierge", "s1")];
    match kind {
        "users" => {
            manifest.with_user(UserSpec::new("ann", "ann", "ann@example.com").with_roles(binding))
        }
        "groups" => {
            manifest.with_group(GroupSpec::new("staff", "Staff", "Staff").with_roles(binding))
        }
        _ => manifest
            .with_service_account(ServiceAccountSpec::new("gate", "gate").with_roles(binding)),
    }
}

/// Apply `manifest`, drop the apply once the server has received a write of
/// `method`, and wait for what is left to settle.
async fn drop_apply_once_sent(
    client: &axiam_sdk::client::AxiamClient,
    server: &MockServer,
    manifest: ManagementManifest,
    method: &str,
) {
    let at = mark(server).await;
    let client = client.clone();
    let apply = tokio::spawn(async move { client.manifest().apply(&manifest).await });
    while writes_since(server, at)
        .await
        .iter()
        .all(|r| r.method.as_str() != method)
    {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    apply.abort();
    assert!(apply.await.unwrap_err().is_cancelled());
    tokio::time::sleep(Duration::from_millis(1500)).await;
}

/// A refusal says that nothing was removed, so there is nothing to restore,
/// cancelled or not: a restore could grant again what somebody else has just
/// taken away.
#[tokio::test]
async fn a_dropped_rebind_restores_nothing_after_a_refused_unassign() {
    for status in [400, 403, 409, 429] {
        log_capture::start();
        let (client, tenant, server, _, _) = a_binding_of("users").await;
        {
            let mut state = tenant.state();
            state.answer_late = Some("DELETE");
            state.refuse_every_unassign = Some(status);
        }
        let at = mark(&server).await;
        drop_apply_once_sent(&client, &server, binding_manifest("users"), "DELETE").await;
        assert_eq!(writes_since(&server, at).await.len(), 1, "{status}");
        assert_eq!(log_capture::events(), Vec::<String>::new(), "{status}");
    }
}

/// `close()` after a dropped `apply` ends the pair too: what is left of it is
/// refused locally, and since nobody receives the result, one error says so.
#[tokio::test]
async fn a_rebind_ended_by_close_is_logged_once() {
    log_capture::start();
    let (client, tenant, server, site, _) = a_binding_of("users").await;
    tenant.state().answer_late = Some("DELETE");
    let (role, user) = {
        let state = tenant.state();
        (state.assignments[0].role, state.assignments[0].subject)
    };
    let at = mark(&server).await;
    let caller = client.clone();
    let apply =
        tokio::spawn(async move { caller.manifest().apply(&binding_manifest("users")).await });
    while writes_since(&server, at).await.is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    apply.abort();
    assert!(apply.await.unwrap_err().is_cancelled());
    client.close().await;
    tokio::time::sleep(Duration::from_millis(1500)).await;

    assert_eq!(
        writes_since(&server, at).await.len(),
        1,
        "nothing after close"
    );
    assert!(tenant.state().assignments.is_empty());
    let events = log_capture::events();
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert!(event.starts_with("ERROR axiam_sdk::manifest "), "{event}");
    for id in [role, user, site] {
        assert!(event.contains(&id.to_string()), "{event}");
    }
}

/// An unassign whose outcome stays unknown, and a restore answered `409`: the
/// binding was there at that moment, which does not say that it stays.
#[tokio::test]
async fn a_conflict_to_a_restore_of_an_unknown_removal_is_logged() {
    log_capture::start();
    let (client, tenant, server, _, _) = a_binding_of("users").await;
    {
        let mut state = tenant.state();
        state.answer_late = Some("DELETE");
        state.refuse_every_unassign = Some(502);
    }
    let at = mark(&server).await;
    drop_apply_once_sent(&client, &server, binding_manifest("users"), "DELETE").await;
    assert_eq!(
        writes_since(&server, at).await.len(),
        2,
        "the restore was tried"
    );
    let events = log_capture::events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].starts_with("ERROR axiam_sdk::manifest "));
}

/// The cancellation does not abort a sent unassign: nothing else is sent until
/// it is answered, and then the assign follows.
#[tokio::test]
async fn nothing_is_sent_while_the_unassign_of_a_dropped_rebind_is_unanswered() {
    let (client, tenant, server, _, _) = a_binding_of("users").await;
    tenant.state().answer_late = Some("DELETE");
    let at = mark(&server).await;
    let caller = client.clone();
    let apply =
        tokio::spawn(async move { caller.manifest().apply(&binding_manifest("users")).await });
    while writes_since(&server, at).await.is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    apply.abort();
    assert!(apply.await.unwrap_err().is_cancelled());
    // The fake holds the answer for 500 ms.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        writes_since(&server, at).await.len(),
        1,
        "only the unassign"
    );
    tokio::time::sleep(Duration::from_millis(1250)).await;
    let methods: Vec<String> = writes_since(&server, at)
        .await
        .iter()
        .map(|r| r.method.to_string())
        .collect();
    assert_eq!(methods, ["DELETE", "POST"]);
}

/// Applying again at once, on a clone of the client, waits for the pair that is
/// still running. Reading the gap would plan a `Create` without the binding's
/// `tenant_scope`, and so widen the role.
#[tokio::test]
async fn applying_again_waits_for_the_pair_and_keeps_tenant_scope() {
    log_capture::start();
    let (client, tenant, server, site, scope) = a_binding_of("users").await;
    tenant.state().answer_late = Some("DELETE");
    let at = mark(&server).await;
    let caller = client.clone();
    let apply =
        tokio::spawn(async move { caller.manifest().apply(&binding_manifest("users")).await });
    while writes_since(&server, at).await.is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    apply.abort();
    assert!(apply.await.unwrap_err().is_cancelled());

    let again = client.clone();
    let report = again
        .manifest()
        .apply(&binding_manifest("users"))
        .await
        .unwrap();
    assert!(report.is_complete(), "{:?}", report.failure());
    tokio::time::sleep(Duration::from_millis(1000)).await;
    {
        let state = tenant.state();
        assert_eq!(state.assignments.len(), 1);
        assert_eq!(state.assignments[0].tenant_scope, Some(vec![scope]));
        assert_eq!(state.assignments[0].resource_id, Some(site));
        assert!(state.assignments[0].inherit);
    }
    assert_eq!(
        writes_since(&server, at).await.len(),
        2,
        "the pair, no more"
    );
    assert_eq!(log_capture::events(), Vec::<String>::new());
}

/// A pair that `close()` ended holds nobody up.
#[tokio::test]
async fn a_pair_ended_by_close_does_not_block_the_next_plan() {
    let (client, tenant, server, _, _) = a_binding_of("users").await;
    tenant.state().answer_late = Some("DELETE");
    let at = mark(&server).await;
    let caller = client.clone();
    let apply =
        tokio::spawn(async move { caller.manifest().apply(&binding_manifest("users")).await });
    while writes_since(&server, at).await.is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    apply.abort();
    assert!(apply.await.unwrap_err().is_cancelled());
    client.close().await;

    let plan = tokio::time::timeout(
        Duration::from_secs(5),
        client.manifest().plan(&binding_manifest("users")),
    )
    .await
    .expect("the pair has ended");
    assert!(plan.is_err(), "the client is closed");
}

/// Two runs on one client wait for each other: the second plans from what the
/// first left, so it writes nothing.
#[tokio::test]
async fn two_applies_at_once_run_one_after_the_other() {
    let (client, tenant, server, _, scope) = a_binding_of("users").await;
    tenant.state().answer_late = Some("DELETE");
    let at = mark(&server).await;
    let (first, second) = (binding_manifest("users"), binding_manifest("users"));
    let (one, two) = (client.manifest(), client.manifest());
    let both = async { tokio::join!(one.apply(&first), two.apply(&second)) };
    let (first, second) = tokio::time::timeout(Duration::from_secs(10), both)
        .await
        .expect("neither waits for the other for ever");
    first.unwrap();
    second.unwrap();
    assert_eq!(writes_since(&server, at).await.len(), 2, "one pair");
    assert_eq!(
        tenant.state().assignments[0].tenant_scope,
        Some(vec![scope])
    );
}

/// The wait for a run that the caller no longer waits for can be given up, and
/// a later `plan` sees what that run left.
#[tokio::test]
async fn the_wait_for_an_abandoned_apply_can_be_cancelled() {
    let (client, tenant, server, _, scope) = a_binding_of("users").await;
    tenant.state().answer_late = Some("DELETE");
    let at = mark(&server).await;
    let caller = client.clone();
    let apply =
        tokio::spawn(async move { caller.manifest().apply(&binding_manifest("users")).await });
    while writes_since(&server, at).await.is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let manifest = binding_manifest("users");
    tokio::time::timeout(Duration::from_millis(50), client.manifest().plan(&manifest))
        .await
        .expect_err("the plan waits for the run under way");
    let plan = client.manifest().plan(&manifest).await.unwrap();
    assert!(plan.is_converged(), "{plan:?}");
    apply.await.unwrap().unwrap();
    assert_eq!(
        tenant.state().assignments[0].tenant_scope,
        Some(vec![scope])
    );
}

/// A pair that ends with the binding in place says nothing.
#[tokio::test]
async fn a_dropped_rebind_that_ends_with_the_binding_logs_nothing() {
    for lost in [false, true] {
        log_capture::start();
        let (client, tenant, server, _, _) = a_binding_of("users").await;
        {
            let mut state = tenant.state();
            state.answer_late = Some("DELETE");
            state.lose_unassign_answer = lost;
        }
        drop_apply_once_sent(&client, &server, binding_manifest("users"), "DELETE").await;
        assert_eq!(tenant.state().assignments.len(), 1);
        assert_eq!(log_capture::events(), Vec::<String>::new(), "lost: {lost}");
    }
}

// ---- S2-R6: a 404 on an unassign ------------------------------------------

#[tokio::test]
async fn a_404_on_a_remove_counts_as_done_and_the_run_goes_on() {
    let m = a_move().await;
    m.tenant.state().unassign_already_gone = true;
    let report = m.client.manifest().apply(&m.manifest).await.unwrap();
    assert!(report.is_complete(), "{:?}", report.failure());
    assert_eq!(report.steps.last().unwrap().1, Outcome::Removed);
}

/// A manifest that flips `inherit` on the assignment `a_move` seeds.
fn flipped() -> ManagementManifest {
    ManagementManifest::new()
        .with_resource(ResourceSpec::new("s1", "site-1", "site"))
        .with_role(RoleSpec::new("concierge", "Concierge", "Concierge"))
        .with_user(
            UserSpec::new("ann", "ann", "ann@example.com")
                .with_roles([RoleBinding::at("concierge", "s1")]),
        )
}

#[tokio::test]
async fn a_404_on_an_update_goes_on_to_the_assign() {
    let m = a_move().await;
    m.tenant.state().unassign_already_gone = true;
    let at = mark(&m.server).await;
    let report = m.client.manifest().apply(&flipped()).await.unwrap();
    assert!(report.is_complete(), "{:?}", report.failure());
    let sent = writes_since(&m.server, at).await;
    let methods: Vec<&str> = sent.iter().map(|r| r.method.as_str()).collect();
    assert_eq!(methods, ["DELETE", "POST"]);
    assert!(m.tenant.state().assignments[0].inherit);
}

#[tokio::test]
async fn an_update_whose_assign_fails_after_a_404_restores_nothing() {
    let m = a_move().await;
    {
        let mut state = m.tenant.state();
        state.unassign_already_gone = true;
        state.refuse_assign_at = Some(m.old_site);
    }
    let at = mark(&m.server).await;
    let report = m.client.manifest().apply(&flipped()).await.unwrap();
    assert_eq!(writes_since(&m.server, at).await.len(), 2, "no restore");
    assert!(
        matches!(report.steps.last().unwrap().1, Outcome::Failed(_)),
        "{:?}",
        report.steps
    );
    assert!(m.tenant.state().assignments.is_empty());
}

// Review F1: only AXIAM's own 404 (a JSON object whose "error" is "not_found")
// says the assignment is gone. A proxy's or an ingress's 404 removed nothing.
#[tokio::test]
async fn a_foreign_404_does_not_count_as_removed() {
    for page in [
        "<html>default backend - 404</html>",
        "",
        r#"{"error":"no_route"}"#,
        r#"["not_found"]"#,
        r#"{"error":404}"#,
    ] {
        for flip in [false, true] {
            let m = a_move().await;
            {
                let mut state = m.tenant.state();
                state.unassign_already_gone = true;
                state.not_found_body = Some(page.to_string());
            }
            let manifest = if flip { flipped() } else { m.manifest.clone() };
            let at = mark(&m.server).await;
            let report = m.client.manifest().apply(&manifest).await.unwrap();
            assert!(!report.is_complete(), "{flip} {page}");
            let posts = writes_since(&m.server, at)
                .await
                .iter()
                .filter(|r| r.method.as_str() == "POST")
                .count();
            assert_eq!(posts, usize::from(!flip), "{flip} {page}");
        }
    }
}

// Review F7: after a 404 the run removed nothing, so a failed assign leaves the
// subject with neither binding, and the failure says so.
#[tokio::test]
async fn a_failed_assign_after_a_404_says_neither_binding_is_held() {
    let m = a_move().await;
    {
        let mut state = m.tenant.state();
        state.unassign_already_gone = true;
        state.refuse_assign_at = Some(m.old_site);
    }
    let report = m.client.manifest().apply(&flipped()).await.unwrap();
    let Outcome::Failed(message) = &report.steps.last().unwrap().1 else {
        panic!("{:?}", report.steps);
    };
    assert!(
        message.contains(
            "the previous assignment was already gone; the subject holds no such binding"
        ),
        "{message}"
    );
}

#[tokio::test]
async fn a_direct_unassign_still_reports_the_404() {
    let m = a_move().await;
    let subject = Uuid::new_v4();
    let roles = m.client.roles();
    for outcome in [
        roles.unassign_from_user(m.role, subject, None).await,
        roles.unassign_from_group(m.role, subject, None).await,
        roles
            .unassign_from_service_account(m.role, subject, None)
            .await,
    ] {
        assert!(outcome.unwrap_err().is_not_found());
    }
}

/// Three scopes on an empty tenant are three `Create`s, then three
/// `NoChange`s, for every kind of subject.
#[tokio::test]
async fn one_role_on_several_scopes_converges() {
    let (_server, tenant, client) = tenant_server().await;
    let three = || {
        [
            RoleBinding::from("concierge"),
            RoleBinding::at("concierge", "s1"),
            RoleBinding::at_only("concierge", "s2"),
        ]
    };
    let manifest = ManagementManifest::new()
        .with_resource(ResourceSpec::new("s1", "site-1", "site"))
        .with_resource(ResourceSpec::new("s2", "site-2", "site"))
        .with_role(RoleSpec::new("concierge", "Concierge", "Concierge"))
        .with_group(GroupSpec::new("staff", "Staff", "Staff").with_roles(three()))
        .with_user(
            UserSpec::new("ann", "ann", "ann@example.com")
                .with_initial_password(axiam_sdk::Sensitive::new(Uuid::new_v4().to_string()))
                .with_roles(three()),
        )
        .with_service_account(
            ServiceAccountSpec::new("gate", "gate-controller").with_roles(three()),
        );
    let plan = client.manifest().plan(&manifest).await.unwrap();
    assert_eq!(bindings(&plan), vec![Change::Create; 9]);
    let report = client.manifest().apply(&manifest).await.unwrap();
    assert!(report.is_complete(), "{:?}", report.failure());
    let again = client.manifest().plan(&manifest).await.unwrap();
    assert_eq!(bindings(&again), vec![Change::NoChange; 9]);
    assert!(
        tenant
            .state()
            .assignments
            .iter()
            .all(|a| a.tenant_scope.is_none())
    );
}

/// A new scope carries the `tenant_scope` the held assignments share; when they
/// differ there is none to choose, and `plan` says so before any write. A plan
/// without a `Create` needs no choice.
#[tokio::test]
async fn differing_tenant_scopes_refuse_a_new_scope_only() {
    let m = a_move().await;
    let user = m.tenant.state().assignments[0].subject;
    m.tenant.seed_assignment(Assignment {
        kind: "users",
        role: m.role,
        subject: user,
        resource_id: None,
        inherit: true,
        tenant_scope: None,
    });
    let at = mark(&m.server).await;
    let text = m
        .client
        .manifest()
        .apply(&m.manifest)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        text.contains("tenant_scope") && text.contains("\"ann\"") && text.contains("\"concierge\""),
        "{text}"
    );
    assert!(writes_since(&m.server, at).await.is_empty());

    // Listing only what is held removes nothing and needs no choice.
    let keep = ManagementManifest::new()
        .with_resource(ResourceSpec::new("s1", "site-1", "site"))
        .with_role(RoleSpec::new("concierge", "Concierge", "Concierge"))
        .with_user(UserSpec::new("ann", "ann", "ann@example.com").with_roles([
            RoleBinding::from("concierge"),
            RoleBinding::at_only("concierge", "s1"),
        ]));
    let plan = m.client.manifest().plan(&keep).await.unwrap();
    assert_eq!(bindings(&plan), vec![Change::NoChange; 2]);
}

/// An empty `tenant_scope` the server holds cannot be carried: as absent it would
/// reach every tenant, and as `[]` it would be refused. `plan` says so first.
#[tokio::test]
async fn an_empty_tenant_scope_the_server_holds_is_never_carried_as_absent() {
    let m = a_move().await;
    m.tenant.state().assignments[0].tenant_scope = Some(Vec::new());
    let at = mark(&m.server).await;

    let text = m
        .client
        .manifest()
        .apply(&m.manifest)
        .await
        .unwrap_err()
        .to_string();

    assert!(text.contains("empty tenant_scope"), "{text}");
    assert!(writes_since(&m.server, at).await.is_empty());
}

/// A resource the same manifest creates has no id yet: the binding on it is a
/// `Create`, and the tenant-wide assignment it replaces a `Remove`.
#[tokio::test]
async fn a_binding_on_a_resource_not_yet_created_matches_no_assignment() {
    let (_server, tenant, client) = tenant_server().await;
    let role = tenant.seed_role("Resident", false);
    let user = tenant.seed_user("ann");
    tenant.seed_assignment(Assignment {
        kind: "users",
        role,
        subject: user,
        resource_id: None,
        inherit: true,
        tenant_scope: None,
    });
    let manifest = ManagementManifest::new()
        .with_resource(ResourceSpec::new("new", "annex", "site"))
        .with_role(RoleSpec::new("resident", "Resident", "Resident"))
        .with_user(
            UserSpec::new("ann", "ann", "ann@example.com")
                .with_roles([RoleBinding::at("resident", "new")]),
        );
    let plan = client.manifest().plan(&manifest).await.unwrap();
    assert_eq!(bindings(&plan), vec![Change::Create, Change::Remove]);
}

/// A subject whose `roles[]` does not name a role keeps every assignment of it.
#[tokio::test]
async fn a_role_the_manifest_does_not_name_for_a_subject_is_left_alone() {
    let (_server, tenant, client) = tenant_server().await;
    let role = tenant.seed_role("Resident", false);
    let user = tenant.seed_user("ann");
    tenant.seed_assignment(Assignment {
        kind: "users",
        role,
        subject: user,
        resource_id: None,
        inherit: true,
        tenant_scope: None,
    });
    let manifest = ManagementManifest::new()
        .with_role(RoleSpec::new("resident", "Resident", "Resident"))
        .with_user(UserSpec::new("ann", "ann", "ann@example.com"));
    let plan = client.manifest().plan(&manifest).await.unwrap();
    assert!(plan.is_converged(), "{:?}", plan.actions);
}

/// One subject, role and resource stated twice is a state the server cannot
/// hold — rejected with zero wire calls, naming all three.
#[tokio::test]
async fn one_scope_bound_twice_is_refused_with_no_wire_call() {
    let (server, _tenant, client) = tenant_server().await;
    let before = mark(&server).await;
    let manifest = ManagementManifest::new()
        .with_resource(ResourceSpec::new("s1", "site-1", "site"))
        .with_role(RoleSpec::new("resident", "Resident", "Lives here"))
        .with_user(UserSpec::new("ann", "ann", "ann@example.com").with_roles([
            RoleBinding::at("resident", "s1"),
            RoleBinding::at_only("resident", "s1"),
        ]));

    let text = client
        .manifest()
        .plan(&manifest)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        text.contains("\"ann\"") && text.contains("\"resident\"") && text.contains("\"s1\""),
        "{text}"
    );

    let plain = ManagementManifest::new()
        .with_role(RoleSpec::new("resident", "Resident", "Lives here"))
        .with_group(GroupSpec::new("g", "G", "G").with_roles(["resident", "resident"]));
    assert!(client.manifest().plan(&plain).await.is_err());
    assert_eq!(mark(&server).await, before, "zero wire calls");
}

/// §27.6.1 item 4: two specs with one natural name would each remove what the
/// other lists.
#[tokio::test]
async fn two_specs_with_one_natural_name_are_refused_with_no_wire_call() {
    let (server, _tenant, client) = tenant_server().await;
    let before = mark(&server).await;
    let base = ManagementManifest::new;
    for manifest in [
        base()
            .with_user(UserSpec::new("first", "same", "a@example.com"))
            .with_user(UserSpec::new("second", "same", "b@example.com")),
        base()
            .with_group(GroupSpec::new("first", "same", "d"))
            .with_group(GroupSpec::new("second", "same", "d")),
        base()
            .with_role(RoleSpec::new("first", "same", "d"))
            .with_role(RoleSpec::new("second", "same", "d")),
        base()
            .with_service_account(ServiceAccountSpec::new("first", "same"))
            .with_service_account(ServiceAccountSpec::new("second", "same")),
    ] {
        let text = client
            .manifest()
            .plan(&manifest)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            ["\"same\"", "\"first\"", "\"second\""]
                .iter()
                .all(|part| text.contains(part)),
            "{text}"
        );
    }
    assert_eq!(mark(&server).await, before);
}

/// A global role bound with `inherit: false` is refused by the server; the
/// manifest says so first when the role is in it.
#[tokio::test]
async fn a_global_role_bound_here_only_is_refused_client_side() {
    let (server, _tenant, client) = tenant_server().await;
    let before = mark(&server).await;
    let manifest = ManagementManifest::new()
        .with_resource(ResourceSpec::new("s1", "site-1", "site"))
        .with_role(RoleSpec::new("admin", "Admin", "Everything").global())
        .with_group(
            GroupSpec::new("g", "G", "G").with_roles([RoleBinding::at_only("admin", "s1")]),
        );
    assert!(client.manifest().plan(&manifest).await.is_err());
    assert_eq!(mark(&server).await, before);
}

/// A plain binding means the tenant-wide scope: over a scoped assignment it is
/// a `Create` and a `Remove` that names the resource.
#[tokio::test]
async fn a_plain_binding_over_a_scoped_assignment_moves_it() {
    let (_server, tenant, client) = tenant_server().await;
    let site = tenant.seed_resource("site-1", json!({}));
    let role = tenant.seed_role("Resident", false);
    let user = tenant.seed_user("ann");
    tenant.seed_assignment(Assignment {
        kind: "users",
        role,
        subject: user,
        resource_id: Some(site),
        inherit: true,
        tenant_scope: None,
    });
    let plan = client
        .manifest()
        .plan(
            &ManagementManifest::new()
                .with_role(RoleSpec::new("resident", "Resident", "Resident"))
                .with_user(UserSpec::new("ann", "ann", "ann@example.com").with_roles(["resident"])),
        )
        .await
        .unwrap();
    assert_eq!(bindings(&plan), vec![Change::Create, Change::Remove]);
    let remove = &plan.actions.last().unwrap().summary;
    assert!(remove.contains(&site.to_string()), "{remove}");
}

// ---------------------------------------------------------------------------
// §27.6.1 item 3 and §27.5 rule 5 — service accounts
// ---------------------------------------------------------------------------

/// A service-account `Create` outcome carries `client_secret` as
/// `Sensitive<T>` — and still does when a later action of the same `apply`
/// fails. A second `apply` is `NoChange` and never rotates the secret.
#[tokio::test]
async fn a_created_service_accounts_secret_survives_a_later_failure_and_is_never_rotated() {
    let (server, tenant, client) = tenant_server().await;
    let site = tenant.seed_resource("site-1", json!({}));
    tenant.state().refuse_assign_at = Some(site);
    let manifest = ManagementManifest::new()
        .with_resource(ResourceSpec::new("s1", "site-1", "site"))
        .with_role(RoleSpec::new("gate", "Gate", "Opens the gate"))
        .with_service_account(
            ServiceAccountSpec::new("ctl", "gate-controller")
                .with_description("Opens the gate")
                .with_roles([RoleBinding::at("gate", "s1")]),
        );

    let report = client.manifest().apply(&manifest).await.unwrap();

    assert!(
        !report.is_complete(),
        "the binding after the account failed"
    );
    let (action, created) = report
        .created_service_accounts()
        .next()
        .expect("the secret is on the report despite the later failure");
    assert_eq!(action.target, Target::ServiceAccount);
    assert!(created.client_secret.expose().starts_with("secret-of-"));
    let rendered = format!("{report:?}");
    assert!(
        !rendered.contains("secret-of-"),
        "§7: the secret must never reach Debug"
    );
    // Ordering (§27.6 rule 5): the account before its binding.
    let account_at = report
        .steps
        .iter()
        .position(|(a, _)| a.target == Target::ServiceAccount);
    let binding_at = report
        .steps
        .iter()
        .position(|(a, _)| a.target == Target::ServiceAccountRole);
    assert!(account_at < binding_at);

    // Fix the cause and re-apply: the account is NoChange, and nothing rotates.
    tenant.state().refuse_assign_at = None;
    let report = client.manifest().apply(&manifest).await.unwrap();
    assert!(report.is_complete(), "{:?}", report.failure());
    let account = report
        .steps
        .iter()
        .find(|(a, _)| a.target == Target::ServiceAccount)
        .unwrap();
    assert_eq!(account.0.change, Change::NoChange);
    assert!(report.created_service_accounts().next().is_none());
    assert!(
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .all(|r| !r.url.path().ends_with("/rotate-secret")),
        "apply never rotates a secret"
    );
    assert!(
        client
            .manifest()
            .plan(&manifest)
            .await
            .unwrap()
            .is_converged()
    );
}

/// The name is the natural key and the server does not enforce it: two
/// existing accounts with the stated name make `plan` fail before any write.
#[tokio::test]
async fn an_ambiguous_service_account_name_fails_plan_before_any_write() {
    let (server, tenant, client) = tenant_server().await;
    tenant.seed_service_account("gate-controller");
    tenant.seed_service_account("gate-controller");
    let manifest = ManagementManifest::new()
        .with_service_account(ServiceAccountSpec::new("ctl", "gate-controller"));

    let err = client.manifest().apply(&manifest).await.unwrap_err();
    assert!(err.to_string().contains("ambiguous"), "{err}");
    assert!(writes(&server).await.is_empty(), "nothing written");
}

/// A stated description that drifts is a sparse `Update` of that field alone;
/// an unstated one is silent.
#[tokio::test]
async fn only_a_stated_description_is_reconciled() {
    let (server, tenant, client) = tenant_server().await;
    tenant.seed_service_account("gate-controller");

    let silent = ManagementManifest::new()
        .with_service_account(ServiceAccountSpec::new("ctl", "gate-controller"));
    assert!(
        client
            .manifest()
            .plan(&silent)
            .await
            .unwrap()
            .is_converged()
    );

    let stated = ManagementManifest::new().with_service_account(
        ServiceAccountSpec::new("ctl", "gate-controller").with_description("Opens the gate"),
    );
    client.manifest().apply(&stated).await.unwrap();
    let update = writes(&server)
        .await
        .into_iter()
        .find(|r| r.method.as_str() == "PUT")
        .unwrap();
    assert_eq!(keys(&body(&update)), vec!["description"]);
    assert!(
        client
            .manifest()
            .plan(&stated)
            .await
            .unwrap()
            .is_converged()
    );
}

/// §27.6 rule 6 over all three additions at once — the test worth more than
/// any other in the section.
#[tokio::test]
async fn apply_then_plan_converges_with_every_addition() {
    let (_server, _tenant, client) = tenant_server().await;
    let manifest = ManagementManifest::new()
        .with_resource(ResourceSpec::new("site", "site-1", "site").with_metadata(json!({ "k": 1 })))
        .with_resource(ResourceSpec::new("flat", "flat-7", "apartment").under("site"))
        .with_role(RoleSpec::new("resident", "Resident", "Lives here"))
        .with_role(RoleSpec::new("concierge", "Concierge", "Runs the site"))
        .with_group(GroupSpec::new("staff", "Staff", "Staff").with_roles(["concierge"]))
        .with_user(
            UserSpec::new("ann", "ann", "ann@example.com")
                .with_initial_password(axiam_sdk::Sensitive::new(Uuid::new_v4().to_string()))
                .with_roles([RoleBinding::at_only("resident", "flat")]),
        )
        .with_service_account(
            ServiceAccountSpec::new("ctl", "gate-controller")
                .with_roles([RoleBinding::at_only("concierge", "site")]),
        );

    let report = client.manifest().apply(&manifest).await.unwrap();
    assert!(report.is_complete(), "{:?}", report.failure());
    let plan = client.manifest().plan(&manifest).await.unwrap();
    assert!(
        plan.is_converged(),
        "apply then plan must converge (§27.6 rule 6)"
    );
}

// A tiny guard that the fake itself refuses a second assignment — the
// property the "bound twice" rule is about — so the tests above are not
// passing against a fake more permissive than the server.
#[tokio::test]
async fn the_fake_enforces_one_assignment_per_subject_role_and_resource() {
    let (server, tenant, _client) = tenant_server().await;
    let role = tenant.seed_role("R", false);
    let user = tenant.seed_user("u");
    let http = reqwest::Client::new();
    let url = format!("{}/api/v1/roles/{role}/users", server.uri());
    let statuses: Vec<u16> = {
        let mut out = Vec::new();
        for _ in 0..2 {
            out.push(
                http.post(&url)
                    .json(&json!({ "user_id": user }))
                    .send()
                    .await
                    .unwrap()
                    .status()
                    .as_u16(),
            );
        }
        out
    };
    assert_eq!(statuses, vec![204, 409]);
}

/// Flipping `inherit` on a group's and a service account's binding is the
/// same unassign-then-assign as for a user: each kind's own unassign route,
/// then an assign carrying the new flag, and the next plan converges.
#[tokio::test]
async fn a_flipped_inherit_rebinds_groups_and_service_accounts_too() {
    let (server, tenant, client) = tenant_server().await;
    let site = tenant.seed_resource("site-1", json!({}));
    let role = tenant.seed_role("Concierge", false);
    let sa = tenant.seed_service_account("gate-controller");
    let group = Uuid::new_v4();
    tenant.state().groups.push(json!({
        "id": group, "tenant_id": TENANT_ID, "name": "Staff", "description": "Staff",
        "metadata": {}, "created_at": NOW, "updated_at": NOW,
    }));
    for (kind, subject) in [("groups", group), ("service-accounts", sa)] {
        tenant.seed_assignment(Assignment {
            kind,
            role,
            subject,
            resource_id: Some(site),
            inherit: true,
            tenant_scope: None,
        });
    }
    let manifest = ManagementManifest::new()
        .with_resource(ResourceSpec::new("site", "site-1", "site"))
        .with_role(RoleSpec::new("concierge", "Concierge", "Concierge"))
        .with_group(
            GroupSpec::new("staff", "Staff", "Staff")
                .with_roles([RoleBinding::at_only("concierge", "site")]),
        )
        .with_service_account(
            ServiceAccountSpec::new("gate", "gate-controller")
                .with_roles([RoleBinding::at_only("concierge", "site")]),
        );

    let at = mark(&server).await;
    let report = client.manifest().apply(&manifest).await.unwrap();
    assert!(report.is_complete(), "{:?}", report.failure());

    let deletes: Vec<String> = requests_since(&server, at)
        .await
        .iter()
        .filter(|r| r.method.as_str() == "DELETE")
        .map(|r| r.url.path().to_string())
        .collect();
    assert_eq!(
        deletes,
        vec![
            format!("/api/v1/roles/{role}/groups/{group}"),
            format!("/api/v1/roles/{role}/service-accounts/{sa}"),
        ]
    );
    assert!(
        tenant.state().assignments.iter().all(|a| !a.inherit),
        "both now stop at the resource"
    );
    assert!(
        client
            .manifest()
            .plan(&manifest)
            .await
            .unwrap()
            .is_converged()
    );
}
