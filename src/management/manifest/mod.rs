//! Declarative management — CONTRACT.md §27.6.
//!
//! The 147 operations of §27 are the floor, not the ceiling. What an
//! application actually does at start-up, in a migration, or in a test fixture
//! is **assert a shape**: this tenant has these resources, with these scopes,
//! these permissions, these roles, and these bindings. Written imperatively
//! that is forty calls wrapped in exists-checks, and it is wrong the second
//! time it runs.
//!
//! ```no_run
//! # use axiam_sdk::client::AxiamClient;
//! use axiam_sdk::management::manifest::{
//!     GrantSpec, ManagementManifest, PermissionSpec, ResourceSpec, RoleSpec, ScopeSpec,
//! };
//!
//! # async fn demo(client: &AxiamClient) -> Result<(), axiam_sdk::AxiamError> {
//! let manifest = ManagementManifest::new()
//!     .with_resource(
//!         ResourceSpec::new("docs", "documents", "collection")
//!             .with_scope(ScopeSpec::new("docs.draft", "draft", "Unpublished documents")),
//!     )
//!     .with_permission(PermissionSpec::new("read", "document:read", "Read a document"))
//!     .with_role(
//!         RoleSpec::new("editor", "Editor", "Edits documents")
//!             .granting(GrantSpec::allow("read").scoped_to(["docs.draft"])),
//!     );
//!
//! // Read-only: shows what would change, touches nothing.
//! let plan = client.manifest().plan(&manifest).await?;
//! println!("{} change(s)", plan.change_count());
//!
//! let report = client.manifest().apply(&manifest).await?;
//! assert!(report.is_complete());
//! # Ok(())
//! # }
//! ```
//!
//! # The rules that matter
//!
//! **[`plan`](Manifest::plan) writes nothing.** Not "nothing important" —
//! nothing. It issues `GET`s only, which is what makes it safe to point at
//! production, and which has its own test asserting the mock transport saw no
//! other verb.
//!
//! **Reconciliation is by natural key.** A manifest is written before the
//! things in it exist, so it cannot name them by id. Each spec carries the key
//! its namespace is unique on — a user's `username`, a role's `name`, a
//! scope's `name` within its resource — and cross-references use a
//! manifest-local `key` resolved during planning.
//!
//! **A field the manifest does not state is never a difference.** That is what
//! makes [`apply`](Manifest::apply) safe against a tenant that also holds
//! hand-made state.
//!
//! **Nothing is ever deleted, with one exception.** §27.6 rule 4 forbids
//! deleting without an explicit per-namespace opt-in; this SDK offers no such
//! opt-in at all, so a manifest that omits an existing role leaves it alone. A
//! manifest is usually a *subset* of a tenant's truth, and a prune would turn
//! "make sure these three roles exist" into "delete the other forty". **The
//! exception is a role binding:** for a subject and a role the manifest names
//! together, the scopes it lists are all of them, and
//! [`apply`](Manifest::apply) removes an assignment of that role on any other
//! ([`Change::Remove`]). Run [`plan`](Manifest::plan) first.
//!
//! **There is no transaction.** See [`ApplyReport`].
//!
//! # Contract 1.51: metadata, scoped bindings, service accounts
//!
//! §27.6.1 made three things explicit that no SDK had:
//!
//! * [`ResourceSpec::with_metadata`] — compared as the **whole** JSON object;
//!   a changed key is an `Update` that sends the whole object.
//! * [`RoleBinding`] — a role bound at a resource, optionally stopping there
//!   (`inherit: false`). From contract 1.75 one role may be bound to a subject
//!   on several resources, and a subject holds it at most once per scope; see
//!   [`RoleBinding`] for how a move, a changed `inherit` and `tenant_scope`
//!   are handled. That needs AXIAM 1.8.0 or later.
//! * [`ServiceAccountSpec`] — reconciled by name, which the server does not
//!   keep unique, so an ambiguous name fails `plan`. A `Create` returns the
//!   one-time `client_secret` on its outcome,
//!   [`Outcome::CreatedServiceAccount`], and [`ApplyReport::created_service_accounts`]
//!   lists them — **the only time the secret is ever returned**. `apply`
//!   never rotates a secret.
//!
//! `webhooks` is named by §27.6 and deliberately not implemented: no consumer
//! has asked for it, and contract 1.51 does not require it.
//!
//! # Contract 1.62: `network`
//!
//! §27.6.2 makes the network namespace — segments, their reply profiles and the
//! tenant's `Session-Timeout` cap — a manifest namespace, planned last: the
//! policy, then the segments, then the profiles. See [`NetworkSpec`] for the
//! natural keys, the version-conditional `replace_*` bodies, how a clamped
//! profile and `filter_ids` are judged, and what a `409` and its `reason_code`
//! mean to an `apply`.

mod builder;
#[macro_use]
mod macros;
mod network;
mod plan;
mod spec;

pub use builder::ManifestBuilder;
pub use network::{NetworkPolicySpec, NetworkProfileSpec, NetworkSegmentSpec, NetworkSpec};
pub use plan::{
    ApplyReport, Change, CreatedServiceAccount, ManagementPlan, Outcome, PlannedAction, Target,
};
pub use spec::{
    GrantSpec, GroupSpec, ManagementManifest, PermissionSpec, ResourceSpec, RoleBinding, RoleSpec,
    ScopeSpec, ServiceAccountSpec, UserSpec,
};

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use uuid::Uuid;

use crate::AxiamError;
use crate::client::AxiamClient;
use crate::management::error::is_definite_refusal;
use crate::management::models;
use crate::management::page::PageRequest;
use plan::{Resolved, topological_order, validate};

/// How many items a planning read asks for per page.
///
/// Planning walks each collection to exhaustion; this is only the page size.
const PLAN_PAGE: u64 = 200;

/// The declarative-management handle, reached from [`AxiamClient::manifest`].
#[derive(Clone, Copy)]
pub struct Manifest<'c> {
    client: &'c AxiamClient,
}

impl std::fmt::Debug for Manifest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Manifest")
    }
}

impl AxiamClient {
    /// Declarative management (CONTRACT.md §27.6) — [`plan`](Manifest::plan)
    /// and [`apply`](Manifest::apply) a [`ManagementManifest`].
    #[must_use]
    pub fn manifest(&self) -> Manifest<'_> {
        Manifest { client: self }
    }
}

/// The client's run gate, held (§27.6.1, "Two runs on one client").
type RunGuard = Arc<tokio::sync::OwnedMutexGuard<()>>;

/// The current state a plan is computed against.
struct Snapshot {
    resources: Vec<models::Resource>,
    scopes: HashMap<Uuid, Vec<models::Scope>>,
    permissions: Vec<models::Permission>,
    roles: Vec<models::Role>,
    groups: Vec<models::Group>,
    users: Vec<models::UserResponse>,
    /// Read only when the manifest names a service account, so a manifest
    /// without that section costs no request it did not cost before 1.51.
    service_accounts: Vec<models::ServiceAccountResponse>,
    role_grants: HashMap<Uuid, Vec<HeldGrant>>,
    role_users: HashMap<Uuid, Vec<Held>>,
    role_groups: HashMap<Uuid, Vec<Held>>,
    role_service_accounts: HashMap<Uuid, Vec<Held>>,
    group_members: HashMap<Uuid, Vec<Uuid>>,
    /// Read only when the manifest has a `network` section (§27.6.2), so a
    /// manifest without one costs no request it did not cost before 1.62.
    network: network::NetworkSnapshot,
}

/// One assignment of a role, as the server holds it — everything a binding
/// `Update` needs to put back if its re-assignment fails (§27.6.1 item 2).
#[derive(Debug, Clone)]
struct Held {
    subject: Uuid,
    resource_id: Option<Uuid>,
    inherit: bool,
    /// Not a manifest field in 1.51, and so never compared — but carried
    /// across an `Update` unchanged, because dropping it would silently widen
    /// an organization-level account's reach (§5.2.3).
    tenant_scope: Option<Vec<Uuid>>,
}

/// Which kind of subject a binding binds a role to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subject {
    Group,
    User,
    ServiceAccount,
}

impl Subject {
    fn target(self) -> Target {
        match self {
            Subject::Group => Target::GroupRole,
            Subject::User => Target::UserRole,
            Subject::ServiceAccount => Target::ServiceAccountRole,
        }
    }

    fn noun(self) -> &'static str {
        match self {
            Subject::Group => "group",
            Subject::User => "user",
            Subject::ServiceAccount => "service account",
        }
    }

    fn resolved(self, resolved: &Resolved) -> &HashMap<String, Uuid> {
        match self {
            Subject::Group => &resolved.groups,
            Subject::User => &resolved.users,
            Subject::ServiceAccount => &resolved.service_accounts,
        }
    }
}

impl<'c> Manifest<'c> {
    /// What reconciling `manifest` would do. **Issues no writes.**
    ///
    /// It first waits for a `plan` or `apply` of the same client that is under
    /// way (see [`apply`](Self::apply)).
    pub async fn plan(&self, manifest: &ManagementManifest) -> Result<ManagementPlan, AxiamError> {
        validate(manifest)?;
        // Every request belongs to the session this started in (§9 rule 10).
        let client = self.client.pinned();
        let this = Manifest { client: &client };
        let _run = this.client.run_gate().lock_owned().await;
        let snapshot = this.read(manifest).await?;
        let (plan, _, _) = this.compute(manifest, &snapshot)?;
        Ok(plan)
    }

    /// Reconcile `manifest`, stopping at the first failure.
    ///
    /// Re-running after fixing the cause is the recovery path, and is safe:
    /// applying twice converges (§27.6 rule 6).
    ///
    /// Dropping the returned future stops the run, with one exception: a role
    /// binding `Update` (unassign, then assign, then on failure restore) that
    /// has started still runs to its end, in a task of its own, so that the
    /// subject is not left without the role. Nobody receives its result; `plan`
    /// again to see it. It cannot outlive the process or the async runtime.
    ///
    /// **Two runs on one client wait for each other.** `plan` and `apply` of
    /// this client, and of every clone and handle of it, run one at a time. A
    /// dropped `apply` whose pair is still under way keeps the others waiting
    /// until the pair has ended, so the next run does not plan the missing
    /// binding as a `Create` without its `tenant_scope`. The wait is bounded by
    /// the request deadlines of the run it waits for, and dropping the waiting
    /// future gives it up. That bound needs the run to be polled: an `apply`
    /// future that is kept but no longer polled holds the others off until it
    /// is dropped, so drop it rather than leave it. Another client or process
    /// is not waited for.
    ///
    /// **`close()`, `logout()` and a new sign-in end that pair too**: what is
    /// left of it is refused locally, and the subject can be left without the
    /// role. An application that wants to close or sign out waits for `apply`
    /// first, for example by running it in a task that it awaits instead of
    /// dropping the future. Where nobody receives the result and the binding is
    /// not known to be in place, one `error` is logged (`tracing` target
    /// `axiam_sdk::manifest`) naming the role, the subject and the resource.
    pub async fn apply(&self, manifest: &ManagementManifest) -> Result<ApplyReport, AxiamError> {
        validate(manifest)?;
        // Every request belongs to the session this started in (§9 rule 10).
        let client = self.client.pinned();
        let this = Manifest { client: &client };
        // Held for the whole run, and by a pair under way after that.
        let run = Arc::new(this.client.run_gate().lock_owned().await);
        let snapshot = this.read(manifest).await?;
        let (plan, mut resolved, steps) = this.compute(manifest, &snapshot)?;
        this.execute(plan, steps, &mut resolved, &run).await
    }

    // -----------------------------------------------------------------
    // Read
    // -----------------------------------------------------------------

    async fn read(&self, manifest: &ManagementManifest) -> Result<Snapshot, AxiamError> {
        let c = self.client;
        // A fresh request per read rather than one reused value: `PageRequest`
        // carries an owned search term since §27.4 rule 4 grew one, so it is
        // `Clone` and no longer `Copy`. The plan is a snapshot of everything,
        // so none of these five is filtered.
        let start = || PageRequest::first(PLAN_PAGE);
        let resources = c.resources().list_all(start()).await?;
        let permissions = c.permissions().list_all(start()).await?;
        let roles = c.roles().list_all(start()).await?;
        let groups = c.groups().list_all(start()).await?;
        let users = c.users().list_all(start()).await?;

        let mut scopes = HashMap::new();
        // Only resources the manifest could match: a tenant with a thousand
        // resources should not cost a thousand scope reads to plan five.
        let wanted: Vec<&models::Resource> = resources
            .iter()
            .filter(|r| manifest.resources.iter().any(|s| s.name == r.name))
            .collect();
        for resource in wanted {
            scopes.insert(resource.id, c.scopes().list(resource.id).await?);
        }

        let with_accounts = !manifest.service_accounts.is_empty();
        let service_accounts = if with_accounts {
            c.service_accounts().list_all(start()).await?
        } else {
            Vec::new()
        };

        let mut role_grants = HashMap::new();
        let mut role_users = HashMap::new();
        let mut role_groups = HashMap::new();
        let mut role_service_accounts = HashMap::new();
        for role in roles
            .iter()
            .filter(|r| manifest.roles.iter().any(|s| s.name == r.name))
        {
            role_grants.insert(
                role.id,
                c.roles()
                    .list_permissions(role.id)
                    .await?
                    .into_iter()
                    .map(|g| HeldGrant {
                        permission: g.permission.id,
                        effect: g.effect,
                        scope_ids: g.scope_ids,
                    })
                    .collect::<Vec<_>>(),
            );
            role_users.insert(
                role.id,
                c.roles()
                    .list_users(role.id)
                    .await?
                    .into_iter()
                    .map(|a| Held {
                        subject: a.user.id,
                        resource_id: a.resource_id,
                        inherit: a.inherit,
                        tenant_scope: a.tenant_scope,
                    })
                    .collect::<Vec<_>>(),
            );
            role_groups.insert(
                role.id,
                c.roles()
                    .list_groups(role.id)
                    .await?
                    .into_iter()
                    .map(|a| Held {
                        subject: a.group.id,
                        resource_id: a.resource_id,
                        inherit: a.inherit,
                        tenant_scope: a.tenant_scope,
                    })
                    .collect::<Vec<_>>(),
            );
            if with_accounts {
                role_service_accounts.insert(
                    role.id,
                    c.roles()
                        .list_service_accounts(role.id)
                        .await?
                        .into_iter()
                        .map(|a| Held {
                            subject: a.service_account.id,
                            resource_id: a.resource_id,
                            inherit: a.inherit,
                            tenant_scope: a.tenant_scope,
                        })
                        .collect::<Vec<_>>(),
                );
            }
        }

        let mut group_members = HashMap::new();
        for group in groups
            .iter()
            .filter(|g| manifest.groups.iter().any(|s| s.name == g.name))
        {
            group_members.insert(
                group.id,
                c.groups()
                    .list_members_all(group.id, start())
                    .await?
                    .into_iter()
                    .map(|u| u.id)
                    .collect::<Vec<_>>(),
            );
        }

        let network = if manifest.network.is_empty() {
            network::NetworkSnapshot::default()
        } else {
            self.read_network(&manifest.network).await?
        };

        Ok(Snapshot {
            resources,
            scopes,
            permissions,
            roles,
            groups,
            users,
            service_accounts,
            role_grants,
            role_users,
            role_groups,
            role_service_accounts,
            group_members,
            network,
        })
    }
}

/// A role → permission grant as the server holds it.
#[derive(Debug, Clone)]
struct HeldGrant {
    permission: Uuid,
    effect: models::PermissionEffect,
    scope_ids: Vec<Uuid>,
}

/// What a stated grant differs in from the held one, as the text of its plan
/// entry; `None` when nothing stated differs. An omitted effect and an empty
/// scope list state nothing ([`GrantSpec`]). Scopes are compared as a set of
/// ids, and a scope still to be created differs by definition.
fn grant_drift(
    grant: &GrantSpec,
    held: &HeldGrant,
    scope_ids: &HashMap<String, Uuid>,
) -> Option<String> {
    let mut differs = Vec::new();
    if let Some(effect) = grant.effect.as_ref().filter(|e| **e != held.effect) {
        differs.push(format!("effect {:?} -> {effect:?}", held.effect));
    }
    if !grant.scopes.is_empty() {
        let stated: Option<HashSet<Uuid>> = grant
            .scopes
            .iter()
            .map(|key| scope_ids.get(key).copied())
            .collect();
        if stated != Some(held.scope_ids.iter().copied().collect()) {
            let names: Vec<String> = held
                .scope_ids
                .iter()
                .map(
                    |id| match scope_ids.iter().find(|(_, known)| *known == id) {
                        Some((key, _)) => key.clone(),
                        None => id.to_string(),
                    },
                )
                .collect();
            differs.push(format!("scopes {names:?} -> {:?}", grant.scopes));
        }
    }
    (!differs.is_empty()).then(|| format!(": {}", differs.join(", ")))
}

/// One executable step, carrying manifest keys rather than ids.
///
/// Keys, not ids, because a child resource's parent may not exist until the
/// step before it runs — the plan is computed once, up front, and resolution
/// has to happen as execution goes.
#[derive(Debug, Clone)]
enum Step {
    Noop,
    CreateResource {
        key: String,
        name: String,
        resource_type: String,
        parent: Option<String>,
        metadata: Option<serde_json::Value>,
    },
    UpdateResource {
        key: String,
        /// Only when it drifted — the body is sparse.
        resource_type: Option<String>,
        /// Only when stated and drifted, and then the **whole** object.
        metadata: Option<serde_json::Value>,
    },
    CreateScope {
        resource: String,
        key: String,
        name: String,
        description: String,
    },
    CreatePermission {
        key: String,
        action: String,
        description: String,
    },
    UpdatePermission {
        key: String,
        description: String,
    },
    CreateRole {
        key: String,
        name: String,
        description: String,
        is_global: bool,
    },
    UpdateRole {
        key: String,
        description: String,
        is_global: bool,
    },
    /// §27.6.1 item 5: revoke, then grant.
    RegrantPermission {
        role: String,
        permission: String,
        effect: Option<models::PermissionEffect>,
        scopes: Vec<String>,
        held: HeldGrant,
    },
    GrantPermission {
        role: String,
        permission: String,
        effect: Option<crate::management::models::PermissionEffect>,
        scopes: Vec<String>,
    },
    CreateGroup {
        key: String,
        name: String,
        description: String,
    },
    UpdateGroup {
        key: String,
        description: String,
    },
    /// A binding that does not exist yet (§27.6.1 item 2).
    AssignRole {
        subject_kind: Subject,
        subject: String,
        role: String,
        resource: Option<String>,
        inherit: bool,
        /// Carried from the assignments of this role already held (§5.2.3).
        tenant_scope: Option<Vec<Uuid>>,
        /// The subject then holds the role on more than one scope, for a
        /// moment at least.
        several: bool,
    },
    /// A binding whose `inherit` differs: unassign, then assign on the same
    /// resource, and on a failed assign put `previous` back.
    RebindRole {
        subject_kind: Subject,
        subject: String,
        role: String,
        inherit: bool,
        previous: Held,
    },
    /// An assignment on a scope the manifest does not list.
    RemoveRole {
        subject_kind: Subject,
        subject: String,
        role: String,
        resource_id: Option<Uuid>,
    },
    CreateServiceAccount {
        key: String,
        name: String,
        description: Option<String>,
    },
    UpdateServiceAccount {
        key: String,
        description: String,
    },
    CreateUser {
        key: String,
        username: String,
        email: String,
        password: crate::Sensitive<String>,
    },
    UpdateUser {
        key: String,
        email: String,
    },
    AddGroupMember {
        group: String,
        user: String,
    },
    /// A `network` action (contract 1.62, §27.6.2).
    Network(network::NetStep),
}

impl<'c> Manifest<'c> {
    // -----------------------------------------------------------------
    // Plan
    // -----------------------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn compute(
        &self,
        manifest: &ManagementManifest,
        snapshot: &Snapshot,
    ) -> Result<(ManagementPlan, Resolved, Vec<Step>), AxiamError> {
        let mut resolved = Resolved::default();
        let mut steps: Vec<(PlannedAction, Step)> = Vec::new();

        let specs: HashMap<&str, &ResourceSpec> = manifest
            .resources
            .iter()
            .map(|r| (r.key.as_str(), r))
            .collect();

        // Resources, parents first — `topological_order` already rejected a
        // cycle during validation, so this cannot loop.
        let order = topological_order(manifest).map_err(AxiamError::network)?;
        for key in &order {
            let spec = specs[key.as_str()];
            let parent_id = spec
                .parent
                .as_ref()
                .map(|p| resolved.resources.get(p).copied());
            // A child whose parent is itself pending cannot already exist, so
            // matching it against a root of the same name would be wrong.
            let parent_pending = matches!(parent_id, Some(None));
            let parent_id = parent_id.flatten();
            let mut matches = snapshot
                .resources
                .iter()
                .filter(|r| !parent_pending && r.name == spec.name && r.parent_id == parent_id);
            let existing = matches.next();
            // §27.6 rule 2: that identity must name one resource.
            let others = matches.count();
            if others > 0 {
                return Err(AxiamError::network(format!(
                    "manifest resource {:?} names {:?} {}, and the server holds {} resources of \
                     that name there; plan cannot tell which one it declares",
                    spec.key,
                    spec.name,
                    spec.parent
                        .as_ref()
                        .map_or_else(|| "with no parent".to_string(), |p| format!("under {p:?}")),
                    others + 1
                )));
            }
            match existing {
                Some(found) => {
                    resolved.resources.insert(spec.key.clone(), found.id);
                    let type_drifted = found.resource_type != spec.resource_type;
                    // §27.6.1 item 1: whole-object JSON equality, and only when
                    // the manifest states it. The server returns `{}` for none,
                    // so a stated `{}` matches that.
                    let metadata_drifted = spec
                        .metadata
                        .as_ref()
                        .is_some_and(|stated| *stated != found.metadata);
                    let drifted = type_drifted || metadata_drifted;
                    steps.push((
                        action(
                            if drifted {
                                Change::Update
                            } else {
                                Change::NoChange
                            },
                            Target::Resource,
                            &spec.key,
                            format!("resource {:?} ({})", spec.name, spec.resource_type),
                        ),
                        if drifted {
                            Step::UpdateResource {
                                key: spec.key.clone(),
                                resource_type: type_drifted.then(|| spec.resource_type.clone()),
                                metadata: if metadata_drifted {
                                    spec.metadata.clone()
                                } else {
                                    None
                                },
                            }
                        } else {
                            Step::Noop
                        },
                    ));
                }
                None => steps.push((
                    action(
                        Change::Create,
                        Target::Resource,
                        &spec.key,
                        format!("resource {:?} ({})", spec.name, spec.resource_type),
                    ),
                    Step::CreateResource {
                        key: spec.key.clone(),
                        name: spec.name.clone(),
                        resource_type: spec.resource_type.clone(),
                        parent: spec.parent.clone(),
                        metadata: spec.metadata.clone(),
                    },
                )),
            }
        }

        // Scopes, under whichever resource declares them.
        for key in &order {
            let spec = specs[key.as_str()];
            let resource_id = resolved.resources.get(&spec.key).copied();
            let empty = Vec::new();
            let existing_scopes = resource_id
                .and_then(|id| snapshot.scopes.get(&id))
                .unwrap_or(&empty);
            for scope in &spec.scopes {
                match existing_scopes.iter().find(|s| s.name == scope.name) {
                    Some(found) => {
                        resolved.scopes.insert(scope.key.clone(), found.id);
                        steps.push((
                            action(
                                Change::NoChange,
                                Target::Scope,
                                &scope.key,
                                format!("scope {:?} on {:?}", scope.name, spec.name),
                            ),
                            Step::Noop,
                        ));
                    }
                    None => steps.push((
                        action(
                            Change::Create,
                            Target::Scope,
                            &scope.key,
                            format!("scope {:?} on {:?}", scope.name, spec.name),
                        ),
                        Step::CreateScope {
                            resource: spec.key.clone(),
                            key: scope.key.clone(),
                            name: scope.name.clone(),
                            description: scope.description.clone(),
                        },
                    )),
                }
            }
        }

        for spec in &manifest.permissions {
            match snapshot
                .permissions
                .iter()
                .find(|p| p.action == spec.action)
            {
                Some(found) => {
                    resolved.permissions.insert(spec.key.clone(), found.id);
                    let drifted = found.description != spec.description;
                    steps.push((
                        action(
                            if drifted {
                                Change::Update
                            } else {
                                Change::NoChange
                            },
                            Target::Permission,
                            &spec.key,
                            format!("permission {:?}", spec.action),
                        ),
                        if drifted {
                            Step::UpdatePermission {
                                key: spec.key.clone(),
                                description: spec.description.clone(),
                            }
                        } else {
                            Step::Noop
                        },
                    ));
                }
                None => steps.push((
                    action(
                        Change::Create,
                        Target::Permission,
                        &spec.key,
                        format!("permission {:?}", spec.action),
                    ),
                    Step::CreatePermission {
                        key: spec.key.clone(),
                        action: spec.action.clone(),
                        description: spec.description.clone(),
                    },
                )),
            }
        }

        for spec in &manifest.roles {
            match snapshot.roles.iter().find(|r| r.name == spec.name) {
                Some(found) => {
                    resolved.roles.insert(spec.key.clone(), found.id);
                    let drifted =
                        found.description != spec.description || found.is_global != spec.is_global;
                    steps.push((
                        action(
                            if drifted {
                                Change::Update
                            } else {
                                Change::NoChange
                            },
                            Target::Role,
                            &spec.key,
                            format!("role {:?}", spec.name),
                        ),
                        if drifted {
                            Step::UpdateRole {
                                key: spec.key.clone(),
                                description: spec.description.clone(),
                                is_global: spec.is_global,
                            }
                        } else {
                            Step::Noop
                        },
                    ));
                }
                None => steps.push((
                    action(
                        Change::Create,
                        Target::Role,
                        &spec.key,
                        format!("role {:?}", spec.name),
                    ),
                    Step::CreateRole {
                        key: spec.key.clone(),
                        name: spec.name.clone(),
                        description: spec.description.clone(),
                        is_global: spec.is_global,
                    },
                )),
            }
        }

        // Role grants. A grant this manifest does not mention is left alone
        // (§27.6 rule 3), so nothing is revoked on its own; `effect` and the
        // scopes of a stated grant are drift (§27.6.1 item 5, contract 1.77).
        for spec in &manifest.roles {
            let held = resolved
                .roles
                .get(&spec.key)
                .and_then(|id| snapshot.role_grants.get(id));
            for grant in &spec.grants {
                let permission_id = resolved.permissions.get(&grant.permission).copied();
                let existing = permission_id.and_then(|pid| {
                    held.and_then(|list| list.iter().find(|h| h.permission == pid))
                });
                let mut summary = format!("role {:?} grants {:?}", spec.name, grant.permission);
                let (change, step) = match existing {
                    None => (
                        Change::Create,
                        Step::GrantPermission {
                            role: spec.key.clone(),
                            permission: grant.permission.clone(),
                            effect: grant.effect.clone(),
                            scopes: grant.scopes.clone(),
                        },
                    ),
                    Some(held) => match grant_drift(grant, held, &resolved.scopes) {
                        None => (Change::NoChange, Step::Noop),
                        Some(drift) => {
                            summary.push_str(&drift);
                            (
                                Change::Update,
                                Step::RegrantPermission {
                                    role: spec.key.clone(),
                                    permission: grant.permission.clone(),
                                    effect: grant.effect.clone(),
                                    scopes: grant.scopes.clone(),
                                    held: held.clone(),
                                },
                            )
                        }
                    },
                };
                steps.push((action(change, Target::RoleGrant, &spec.key, summary), step));
            }
        }

        for spec in &manifest.groups {
            match snapshot.groups.iter().find(|g| g.name == spec.name) {
                Some(found) => {
                    resolved.groups.insert(spec.key.clone(), found.id);
                    let drifted = found.description != spec.description;
                    steps.push((
                        action(
                            if drifted {
                                Change::Update
                            } else {
                                Change::NoChange
                            },
                            Target::Group,
                            &spec.key,
                            format!("group {:?}", spec.name),
                        ),
                        if drifted {
                            Step::UpdateGroup {
                                key: spec.key.clone(),
                                description: spec.description.clone(),
                            }
                        } else {
                            Step::Noop
                        },
                    ));
                }
                None => steps.push((
                    action(
                        Change::Create,
                        Target::Group,
                        &spec.key,
                        format!("group {:?}", spec.name),
                    ),
                    Step::CreateGroup {
                        key: spec.key.clone(),
                        name: spec.name.clone(),
                        description: spec.description.clone(),
                    },
                )),
            }
        }

        for spec in &manifest.groups {
            steps.extend(plan_bindings(
                Subject::Group,
                &spec.key,
                &spec.name,
                &spec.roles,
                &snapshot.role_groups,
                &resolved,
            )?);
        }

        for spec in &manifest.users {
            match snapshot.users.iter().find(|u| u.username == spec.username) {
                Some(found) => {
                    resolved.users.insert(spec.key.clone(), found.id);
                    let drifted = found.email != spec.email;
                    steps.push((
                        action(
                            if drifted {
                                Change::Update
                            } else {
                                Change::NoChange
                            },
                            Target::User,
                            &spec.key,
                            format!("user {:?}", spec.username),
                        ),
                        if drifted {
                            Step::UpdateUser {
                                key: spec.key.clone(),
                                email: spec.email.clone(),
                            }
                        } else {
                            Step::Noop
                        },
                    ));
                }
                None => {
                    // §27.6 rule 1: catch this here, before anything has been
                    // written, rather than halfway through an apply.
                    let password = spec.initial_password.clone().ok_or_else(|| {
                        AxiamError::network(format!(
                            "user {:?} does not exist and would be created, but the spec carries \
                             no initial_password",
                            spec.username
                        ))
                    })?;
                    steps.push((
                        action(
                            Change::Create,
                            Target::User,
                            &spec.key,
                            format!("user {:?}", spec.username),
                        ),
                        Step::CreateUser {
                            key: spec.key.clone(),
                            username: spec.username.clone(),
                            email: spec.email.clone(),
                            password,
                        },
                    ));
                }
            }
        }

        for spec in &manifest.users {
            let user_id = resolved.users.get(&spec.key).copied();
            steps.extend(plan_bindings(
                Subject::User,
                &spec.key,
                &spec.username,
                &spec.roles,
                &snapshot.role_users,
                &resolved,
            )?);
            for group_key in &spec.groups {
                let group_id = resolved.groups.get(group_key).copied();
                let present = matches!(
                    (group_id, user_id),
                    (Some(gid), Some(uid))
                        if snapshot.group_members.get(&gid).is_some_and(|l| l.contains(&uid))
                );
                steps.push((
                    action(
                        if present {
                            Change::NoChange
                        } else {
                            Change::Create
                        },
                        Target::GroupMember,
                        &spec.key,
                        format!("user {:?} is in group {group_key:?}", spec.username),
                    ),
                    if present {
                        Step::Noop
                    } else {
                        Step::AddGroupMember {
                            group: group_key.clone(),
                            user: spec.key.clone(),
                        }
                    },
                ));
            }
        }

        // Service accounts, then their bindings (§27.6 rule 5, as 1.51 names it).
        for spec in &manifest.service_accounts {
            let mut matching = snapshot
                .service_accounts
                .iter()
                .filter(|a| a.name == spec.name);
            let found = matching.next();
            // §27.6.1 item 3: the name is the natural key and the server does
            // not enforce it. Two matches means `plan` cannot know which one the
            // manifest describes, and reconciling either would be a guess.
            if found.is_some() && matching.next().is_some() {
                return Err(AxiamError::network(format!(
                    "service account {:?} is ambiguous: more than one existing account is named \
                     {:?}, and a service account's name is not unique on the server — rename one, \
                     or remove it from the manifest",
                    spec.key, spec.name
                )));
            }
            let summary = format!("service account {:?}", spec.name);
            match found {
                Some(found) => {
                    resolved.service_accounts.insert(spec.key.clone(), found.id);
                    let drifted = spec
                        .description
                        .as_ref()
                        .is_some_and(|d| found.description.as_ref() != Some(d));
                    steps.push((
                        action(
                            if drifted {
                                Change::Update
                            } else {
                                Change::NoChange
                            },
                            Target::ServiceAccount,
                            &spec.key,
                            summary,
                        ),
                        match (&spec.description, drifted) {
                            (Some(description), true) => Step::UpdateServiceAccount {
                                key: spec.key.clone(),
                                description: description.clone(),
                            },
                            _ => Step::Noop,
                        },
                    ));
                }
                None => steps.push((
                    action(Change::Create, Target::ServiceAccount, &spec.key, summary),
                    Step::CreateServiceAccount {
                        key: spec.key.clone(),
                        name: spec.name.clone(),
                        description: spec.description.clone(),
                    },
                )),
            }
        }
        for spec in &manifest.service_accounts {
            steps.extend(plan_bindings(
                Subject::ServiceAccount,
                &spec.key,
                &spec.name,
                &spec.roles,
                &snapshot.role_service_accounts,
                &resolved,
            )?);
        }

        // §27.6.2 item 2: the `network` namespace, appended last — policy,
        // segments, profiles — so that a manifest without a `network` section
        // plans exactly as it did before 1.62.
        network::plan(
            &manifest.network,
            &snapshot.network,
            &mut resolved,
            &mut steps,
        )?;

        let (actions, pending): (Vec<_>, Vec<_>) = steps.into_iter().unzip();
        Ok((ManagementPlan { actions }, resolved, pending))
    }
}

/// Plan one subject's role bindings (§27.6.1 item 2).
///
/// The natural key is `(subject, role, resource)`, a tenant-wide assignment
/// being a scope of its own, and for a role the subject's `roles[]` names the
/// scopes listed are all of them: an assignment on any other is a `Remove`.
/// Within one role the order is `Create`, `Update`, `Remove`, so nothing is
/// taken away before what replaces it is there.
fn plan_bindings(
    kind: Subject,
    subject_key: &str,
    subject_label: &str,
    bindings: &[RoleBinding],
    held_by_role: &HashMap<Uuid, Vec<Held>>,
    resolved: &Resolved,
) -> Result<Vec<(PlannedAction, Step)>, AxiamError> {
    let subject_id = kind.resolved(resolved).get(subject_key).copied();
    let noun = kind.noun();
    let mut roles: Vec<&str> = Vec::new();
    for role in bindings.iter().map(RoleBinding::role) {
        if !roles.contains(&role) {
            roles.push(role);
        }
    }

    let mut steps = Vec::new();
    for role in roles {
        let held: Vec<&Held> = match (resolved.roles.get(role), subject_id) {
            (Some(role), Some(subject)) => held_by_role
                .get(role)
                .into_iter()
                .flatten()
                .filter(|h| h.subject == subject)
                .collect(),
            _ => Vec::new(),
        };
        let wanted: Vec<&RoleBinding> = bindings.iter().filter(|b| b.role() == role).collect();
        let several = wanted.len() > 1 || !held.is_empty();
        let mut listed: Vec<Option<Uuid>> = Vec::new();
        let mut entries = Vec::new();
        for binding in wanted {
            // `None` here is a resource still to be created: no assignment can
            // be on it yet.
            let scope: Option<Option<Uuid>> = match binding.resource() {
                None => Some(None),
                Some(key) => resolved.resources.get(key).map(|id| Some(*id)),
            };
            if let Some(scope) = scope {
                if listed.contains(&scope) {
                    return Err(AxiamError::network(format!(
                        "manifest is not reconcilable: {noun} {subject_label:?} binds role \
                         {role:?} twice on one resource, under two resource keys"
                    )));
                }
                listed.push(scope);
            }
            let existing =
                scope.and_then(|scope| held.iter().copied().find(|h| h.resource_id == scope));

            let mut summary = format!("{noun} {subject_label:?} holds role {role:?}");
            if let Some(resource) = binding.resource() {
                summary.push_str(&format!(" at {resource:?}"));
                if !binding.inherit() {
                    summary.push_str(" (here only)");
                }
            }
            let (change, step) = match existing {
                Some(h) if h.inherit == binding.inherit() => (Change::NoChange, Step::Noop),
                Some(h) if h.tenant_scope.as_ref().is_some_and(Vec::is_empty) => {
                    return Err(empty_scope_held(noun, subject_label, role));
                }
                Some(h) => (
                    Change::Update,
                    Step::RebindRole {
                        subject_kind: kind,
                        subject: subject_key.to_string(),
                        role: role.to_string(),
                        inherit: binding.inherit(),
                        previous: h.clone(),
                    },
                ),
                None => {
                    let tenant_scope = shared_tenant_scope(&held).ok_or_else(|| {
                        AxiamError::network(format!(
                            "manifest is not reconcilable: the assignments of role {role:?} that \
                             {noun} {subject_label:?} holds differ in tenant_scope, so a new one \
                             has none to carry; make it with roles.assign_to_*, which states \
                             tenant_scope (CONTRACT.md §27.6.1)"
                        ))
                    })?;
                    if tenant_scope.as_ref().is_some_and(Vec::is_empty) {
                        return Err(empty_scope_held(noun, subject_label, role));
                    }
                    if let Some(tenants) = &tenant_scope {
                        summary.push_str(&format!(" with tenant_scope {tenants:?}"));
                    }
                    (
                        Change::Create,
                        Step::AssignRole {
                            subject_kind: kind,
                            subject: subject_key.to_string(),
                            role: role.to_string(),
                            resource: binding.resource().map(str::to_string),
                            inherit: binding.inherit(),
                            tenant_scope,
                            several,
                        },
                    )
                }
            };
            entries.push((action(change, kind.target(), subject_key, summary), step));
        }
        entries.sort_by_key(|(action, _)| match action.change {
            Change::Create => 0,
            Change::Update => 1,
            _ => 2,
        });
        steps.append(&mut entries);

        // Tenant-wide first, then by resource id, so that two plans agree.
        let mut unlisted: Vec<Option<Uuid>> = held
            .iter()
            .map(|h| h.resource_id)
            .filter(|scope| !listed.contains(scope))
            .collect();
        unlisted.sort_unstable();
        for resource_id in unlisted {
            let at = match resource_id {
                None => "tenant-wide".to_string(),
                Some(id) => match resolved.resources.iter().find(|(_, known)| **known == id) {
                    Some((key, _)) => format!("at {key:?}"),
                    None => format!("at resource {id}"),
                },
            };
            steps.push((
                action(
                    Change::Remove,
                    kind.target(),
                    subject_key,
                    format!("{noun} {subject_label:?} no longer holds role {role:?} {at}"),
                ),
                Step::RemoveRole {
                    subject_kind: kind,
                    subject: subject_key.to_string(),
                    role: role.to_string(),
                    resource_id,
                },
            ));
        }
    }
    Ok(steps)
}

/// An assignment the server holds with an empty `tenant_scope` cannot be made again: left out,
/// the list would reach every tenant (CONTRACT.md §5.2.3 rule 1).
fn empty_scope_held(noun: &str, subject: &str, role: &str) -> AxiamError {
    AxiamError::network(format!(
        "manifest is not reconcilable: {noun} {subject:?} holds role {role:?} with an empty \
         tenant_scope, which a new assignment cannot carry (CONTRACT.md §5.2.3 rule 1)"
    ))
}

/// The `tenant_scope` a new assignment carries over from the ones already held:
/// theirs when they all name the same set of tenants, absent when there is
/// none, and `None` when they differ and there is no right value.
fn shared_tenant_scope(held: &[&Held]) -> Option<Option<Vec<Uuid>>> {
    let mut scopes = held.iter().map(|h| {
        h.tenant_scope.clone().map(|mut tenants| {
            tenants.sort_unstable();
            tenants.dedup();
            tenants
        })
    });
    let first = scopes.next().unwrap_or_default();
    scopes.all(|other| other == first).then_some(first)
}

fn action(change: Change, target: Target, key: &str, summary: String) -> PlannedAction {
    PlannedAction {
        change,
        target,
        key: key.to_string(),
        summary,
    }
}

impl<'c> Manifest<'c> {
    // -----------------------------------------------------------------
    // Apply
    // -----------------------------------------------------------------

    /// Run the plan, stopping at the first failure.
    ///
    /// §27.6 rule 7: there is no transaction across 147 independent HTTP
    /// endpoints, so this reports what each step did, stops rather than
    /// continuing blindly past a failure, and offers no rollback.
    async fn execute(
        &self,
        plan: ManagementPlan,
        steps: Vec<Step>,
        resolved: &mut Resolved,
        run: &RunGuard,
    ) -> Result<ApplyReport, AxiamError> {
        let mut out: Vec<(PlannedAction, Outcome)> = Vec::with_capacity(plan.actions.len());
        let mut stopped = false;
        for (action, step) in plan.actions.into_iter().zip(steps) {
            if stopped {
                out.push((action, Outcome::NotAttempted));
                continue;
            }
            if matches!(step, Step::Noop) {
                out.push((action, Outcome::Unchanged));
                continue;
            }
            let done = match action.change {
                Change::Create => Outcome::Created,
                Change::Remove => Outcome::Removed,
                _ => Outcome::Updated,
            };
            let several = matches!(step, Step::AssignRole { several: true, .. });
            match self.run(step, resolved, run).await {
                Ok(Done::Plain) => out.push((action, done)),
                // §27.5 rule 5: the body, secret and all, on this action's
                // outcome — never summarised as a bare "created".
                Ok(Done::ServiceAccount(response)) => out.push((
                    action,
                    Outcome::CreatedServiceAccount(CreatedServiceAccount(response)),
                )),
                // §27.6.2 item 5: a `409` on a network write is that action's
                // failure, and its `reason_code` is data on the outcome — the
                // caller branches on it, never on the message.
                Err(StepError::Plain(e)) if action.target.is_network() && e.is_conflict() => {
                    stopped = true;
                    out.push((
                        action,
                        Outcome::Conflict {
                            message: e.to_string(),
                            reason_code: e.reason_code().map(str::to_string),
                        },
                    ));
                }
                Err(StepError::Plain(e)) => {
                    stopped = true;
                    let mut message = e.to_string();
                    if action.change == Change::Remove {
                        message.push_str("; the assignment remains, and applying again removes it");
                    } else if several && e.is_conflict() {
                        message.push_str(
                            "; one role on several scopes needs AXIAM \
                             1.8.0 or later",
                        );
                    }
                    out.push((action, Outcome::Failed(message)));
                }
                Err(StepError::NothingHeld(e)) => {
                    stopped = true;
                    out.push((
                        action,
                        Outcome::Failed(format!(
                            "{e}; the previous assignment was already gone; the subject holds no \
                             such binding"
                        )),
                    ));
                }
                Err(StepError::GrantLost(e)) => {
                    stopped = true;
                    out.push((
                        action,
                        Outcome::GrantUpdateFailed {
                            error: e.to_string(),
                        },
                    ));
                }
                Err(StepError::Rebind(failure)) => {
                    let RebindFailure { error, restore } = *failure;
                    stopped = true;
                    out.push((
                        action,
                        Outcome::BindingUpdateFailed {
                            error: error.to_string(),
                            restore: restore.map_err(|e| e.to_string()),
                        },
                    ));
                }
            }
        }
        Ok(ApplyReport { steps: out })
    }

    #[allow(clippy::too_many_lines)]
    async fn run(
        &self,
        step: Step,
        resolved: &mut Resolved,
        gate: &RunGuard,
    ) -> Result<Done, StepError> {
        let c = self.client;
        match step {
            Step::Noop => {}
            Step::CreateResource {
                key,
                name,
                resource_type,
                parent,
                metadata,
            } => {
                let parent_id = match parent {
                    Some(p) => Some(lookup(&resolved.resources, &p, "resource")?),
                    None => None,
                };
                let created = c
                    .resources()
                    .create(&models::CreateResourceRequest {
                        name,
                        resource_type,
                        parent_id,
                        metadata,
                    })
                    .await?;
                resolved.resources.insert(key, created.id);
            }
            Step::UpdateResource {
                key,
                resource_type,
                metadata,
            } => {
                let id = lookup(&resolved.resources, &key, "resource")?;
                c.resources()
                    .update(
                        id,
                        &models::UpdateResourceRequest {
                            resource_type,
                            metadata,
                            ..Default::default()
                        },
                    )
                    .await?;
            }
            Step::CreateScope {
                resource,
                key,
                name,
                description,
            } => {
                let resource_id = lookup(&resolved.resources, &resource, "resource")?;
                let created = c
                    .scopes()
                    .create(
                        resource_id,
                        &models::CreateScopeRequest { name, description },
                    )
                    .await?;
                resolved.scopes.insert(key, created.id);
            }
            Step::CreatePermission {
                key,
                action,
                description,
            } => {
                let created = c
                    .permissions()
                    .create(&models::CreatePermissionRequest {
                        action,
                        description,
                    })
                    .await?;
                resolved.permissions.insert(key, created.id);
            }
            Step::UpdatePermission { key, description } => {
                let id = lookup(&resolved.permissions, &key, "permission")?;
                c.permissions()
                    .update(
                        id,
                        &models::UpdatePermissionRequest {
                            description: Some(description),
                            ..Default::default()
                        },
                    )
                    .await?;
            }
            Step::CreateRole {
                key,
                name,
                description,
                is_global,
            } => {
                let created = c
                    .roles()
                    .create(&models::CreateRoleRequest {
                        name,
                        description,
                        is_global,
                    })
                    .await?;
                resolved.roles.insert(key, created.id);
            }
            Step::UpdateRole {
                key,
                description,
                is_global,
            } => {
                let id = lookup(&resolved.roles, &key, "role")?;
                c.roles()
                    .update(
                        id,
                        &models::UpdateRole {
                            description: Some(description),
                            is_global: Some(is_global),
                            ..Default::default()
                        },
                    )
                    .await?;
            }
            Step::GrantPermission {
                role,
                permission,
                effect,
                scopes,
            } => {
                let role_id = lookup(&resolved.roles, &role, "role")?;
                let permission_id = lookup(&resolved.permissions, &permission, "permission")?;
                let scope_ids = scopes
                    .iter()
                    .map(|s| lookup(&resolved.scopes, s, "scope"))
                    .collect::<Result<Vec<_>, _>>()?;
                c.roles()
                    .grant_permission(role_id, &grant_request(permission_id, effect, scope_ids))
                    .await?;
            }
            Step::RegrantPermission {
                role,
                permission,
                effect,
                scopes,
                held,
            } => {
                // Every lookup before the first write, as for a rebind.
                let role_id = lookup(&resolved.roles, &role, "role")?;
                let permission_id = lookup(&resolved.permissions, &permission, "permission")?;
                let scope_ids = if scopes.is_empty() {
                    held.scope_ids.clone()
                } else {
                    scopes
                        .iter()
                        .map(|s| lookup(&resolved.scopes, s, "scope"))
                        .collect::<Result<Vec<_>, _>>()?
                };
                let effect = effect.unwrap_or_else(|| held.effect.clone());
                // An effect this SDK does not know is never sent back (§34.4 R-22), so it
                // cannot be carried over: say so while the old grant is still there.
                if matches!(effect, models::PermissionEffect::Unknown(_)) {
                    return Err(AxiamError::network(
                        "the held grant has an effect this SDK does not know; state the effect",
                    )
                    .into());
                }
                let wanted = grant_request(permission_id, Some(effect), scope_ids);
                let gate = Arc::clone(gate);
                let client = self.client.clone();
                let (caller, _waiting) = tokio::sync::oneshot::channel::<()>();
                crate::detached::run_detached(async move {
                    let _gate = gate;
                    let this = Manifest { client: &client };
                    Ok(this.regrant(role_id, wanted, held, caller).await)
                })
                .await??;
            }
            Step::CreateGroup {
                key,
                name,
                description,
            } => {
                let created = c
                    .groups()
                    .create(&models::CreateGroupRequest {
                        name,
                        description,
                        metadata: None,
                    })
                    .await?;
                resolved.groups.insert(key, created.id);
            }
            Step::UpdateGroup { key, description } => {
                let id = lookup(&resolved.groups, &key, "group")?;
                c.groups()
                    .update(
                        id,
                        &models::UpdateGroup {
                            description: Some(description),
                            ..Default::default()
                        },
                    )
                    .await?;
            }
            Step::CreateUser {
                key,
                username,
                email,
                password,
            } => {
                let created = c
                    .users()
                    .create(&models::CreateUserRequest {
                        username,
                        email,
                        password,
                        metadata: None,
                        opaque: None,
                    })
                    .await?;
                resolved.users.insert(key, created.id);
            }
            Step::UpdateUser { key, email } => {
                let id = lookup(&resolved.users, &key, "user")?;
                c.users()
                    .update(
                        id,
                        &models::UpdateUserRequest {
                            email: Some(email),
                            ..Default::default()
                        },
                    )
                    .await?;
            }
            Step::AssignRole {
                subject_kind,
                subject,
                role,
                resource,
                inherit,
                tenant_scope,
                several: _,
            } => {
                let role_id = lookup(&resolved.roles, &role, "role")?;
                let subject_id = lookup(
                    subject_kind.resolved(resolved),
                    &subject,
                    subject_kind.noun(),
                )?;
                let resource_id = resource
                    .as_deref()
                    .map(|r| lookup(&resolved.resources, r, "resource"))
                    .transpose()?;
                self.assign(
                    subject_kind,
                    role_id,
                    subject_id,
                    resource_id,
                    inherit,
                    tenant_scope,
                )
                .await?;
            }
            Step::RemoveRole {
                subject_kind,
                subject,
                role,
                resource_id,
            } => {
                let role_id = lookup(&resolved.roles, &role, "role")?;
                let subject_id = lookup(
                    subject_kind.resolved(resolved),
                    &subject,
                    subject_kind.noun(),
                )?;
                self.unassign_for_plan(subject_kind, role_id, subject_id, resource_id)
                    .await?;
            }
            Step::RebindRole {
                subject_kind,
                subject,
                role,
                inherit,
                previous,
            } => {
                // Every lookup before the first write: once the old assignment
                // is gone, nothing but the server may stop the new one.
                let role_id = lookup(&resolved.roles, &role, "role")?;
                let subject_id = lookup(
                    subject_kind.resolved(resolved),
                    &subject,
                    subject_kind.noun(),
                )?;
                // The task keeps the run's gate until it ends, however it
                // ends: no other run of this client sees the gap.
                let gate = Arc::clone(gate);
                // A task of its own: dropping `apply` after the unassign must
                // not leave the subject without the role.
                let client = self.client.clone();
                // Closed once `apply` is dropped, which the task reads.
                let (caller, _waiting) = tokio::sync::oneshot::channel::<()>();
                crate::detached::run_detached(async move {
                    let _gate = gate;
                    let this = Manifest { client: &client };
                    Ok(this
                        .rebind(subject_kind, role_id, subject_id, inherit, previous, caller)
                        .await)
                })
                .await??;
            }
            Step::CreateServiceAccount {
                key,
                name,
                description,
            } => {
                let created = c
                    .service_accounts()
                    .create(&models::CreateServiceAccountRequest { name, description })
                    .await?;
                resolved.service_accounts.insert(key, created.id);
                return Ok(Done::ServiceAccount(Box::new(created)));
            }
            Step::UpdateServiceAccount { key, description } => {
                let id = lookup(&resolved.service_accounts, &key, "service account")?;
                c.service_accounts()
                    .update(
                        id,
                        &models::UpdateServiceAccount {
                            description: Some(description),
                            ..Default::default()
                        },
                    )
                    .await?;
            }
            Step::AddGroupMember { group, user } => {
                let group_id = lookup(&resolved.groups, &group, "group")?;
                let user_id = lookup(&resolved.users, &user, "user")?;
                c.groups()
                    .add_member(group_id, &models::AddMemberRequest { user_id })
                    .await?;
            }
            Step::Network(step) => return self.run_network(step, resolved).await,
        }
        Ok(Done::Plain)
    }

    /// §27.6.1 item 2, the `Update` of a binding: unassign, assign, and on a
    /// failed assign restore what was there. Run through `run_detached`.
    async fn rebind(
        &self,
        subject_kind: Subject,
        role_id: Uuid,
        subject_id: Uuid,
        inherit: bool,
        previous: Held,
        caller: tokio::sync::oneshot::Sender<()>,
    ) -> Result<(), StepError> {
        let resource_id = previous.resource_id;

        // There is no update endpoint: unassign, then assign. A failed
        // unassign changes nothing and is an ordinary failure.
        let removed = match self
            .unassign_for_plan(subject_kind, role_id, subject_id, resource_id)
            .await
        {
            Ok(removed) => removed,
            Err(error) => {
                // A caller that stopped waiting cannot look and run `apply`
                // again. Where the server may have carried the unassign out,
                // the previous binding is assigned again (§27.6.1). The removal
                // may still follow, so a `409` to this assign does not show that
                // the binding stays. After a refusal there is
                // nothing to restore, and a restore could grant again what
                // somebody else has just taken away.
                if caller.is_closed() && self.outcome_unknown(&error) {
                    let restore = self
                        .assign(
                            subject_kind,
                            role_id,
                            subject_id,
                            previous.resource_id,
                            previous.inherit,
                            previous.tenant_scope,
                        )
                        .await;
                    if restore.is_err() {
                        report_lost_binding(subject_kind, role_id, subject_id, resource_id);
                    }
                }
                return Err(error.into());
            }
        };
        if let Err(error) = self
            .assign(
                subject_kind,
                role_id,
                subject_id,
                resource_id,
                inherit,
                // Carried across unchanged: the manifest is silent on
                // it, and dropping it would widen the subject's reach.
                previous.tenant_scope.clone(),
            )
            .await
        {
            // Nothing was removed by this run: nothing to restore.
            if !removed {
                if caller.is_closed() {
                    report_lost_binding(subject_kind, role_id, subject_id, resource_id);
                }
                return Err(StepError::NothingHeld(error));
            }
            // The subject now holds no such role. Put the previous
            // binding back, and report both results.
            let restore = self
                .assign(
                    subject_kind,
                    role_id,
                    subject_id,
                    previous.resource_id,
                    previous.inherit,
                    previous.tenant_scope,
                )
                .await;
            if caller.is_closed() && !holds_binding(&restore) {
                report_lost_binding(subject_kind, role_id, subject_id, resource_id);
            }
            return Err(StepError::Rebind(Box::new(RebindFailure {
                error,
                restore,
            })));
        }
        Ok(())
    }

    /// §27.6.1 item 5: revoke the held grant, then make the new one. Run through
    /// `run_detached`, so a dropped `apply` does not leave the role with neither.
    async fn regrant(
        &self,
        role_id: Uuid,
        wanted: models::GrantPermissionRequest,
        held: HeldGrant,
        caller: tokio::sync::oneshot::Sender<()>,
    ) -> Result<(), StepError> {
        let roles = self.client.roles();
        match roles.revoke_permission(role_id, held.permission).await {
            Ok(()) => {}
            // AXIAM's own 404: the grant the plan wanted gone is not there.
            Err(e) if e.is_not_found() && e.error_code() == Some("not_found") => {}
            Err(error) => {
                // As for a rebind: a caller that stopped waiting cannot look, so where the
                // revoke may have happened, the old grant is made again.
                if caller.is_closed() && self.outcome_unknown(&error) {
                    let old = grant_request(held.permission, Some(held.effect), held.scope_ids);
                    // A 409 says the grant is still there.
                    if !holds_binding(&roles.grant_permission(role_id, &old).await) {
                        report_lost_grant(role_id, held.permission);
                    }
                }
                return Err(error.into());
            }
        }
        if let Err(error) = roles.grant_permission(role_id, &wanted).await {
            if caller.is_closed() {
                report_lost_grant(role_id, held.permission);
            }
            return Err(StepError::GrantLost(error));
        }
        Ok(())
    }

    /// Whether the server may have carried out a write that failed with `error`.
    fn outcome_unknown(&self, error: &AxiamError) -> bool {
        // In a browser the answer to a request of a session that has ended is
        // discarded and read as a `401`, so it says nothing about the write.
        #[cfg(target_arch = "wasm32")]
        if self.client.cookies_of(self.client.session_epoch()).is_err() {
            return true;
        }
        !is_definite_refusal(error)
    }

    /// `roles.assign_to_*`, for whichever kind of subject.
    ///
    /// `inherit` reaches the wire only as `false` (§27.13 S-10 rule 1), so an
    /// inheritable assignment's body stays byte-for-byte a pre-1.51 body.
    async fn assign(
        &self,
        kind: Subject,
        role_id: Uuid,
        subject_id: Uuid,
        resource_id: Option<Uuid>,
        inherit: bool,
        tenant_scope: Option<Vec<Uuid>>,
    ) -> Result<(), AxiamError> {
        let roles = self.client.roles();
        let inherit = if inherit { None } else { Some(false) };
        match kind {
            Subject::Group => {
                roles
                    .assign_to_group(
                        role_id,
                        &models::AssignRoleToGroupRequest {
                            group_id: subject_id,
                            inherit,
                            resource_id,
                            tenant_scope,
                        },
                    )
                    .await
            }
            Subject::User => {
                roles
                    .assign_to_user(
                        role_id,
                        &models::AssignRoleToUserRequest {
                            user_id: subject_id,
                            inherit,
                            resource_id,
                            tenant_scope,
                        },
                    )
                    .await
            }
            Subject::ServiceAccount => {
                roles
                    .assign_to_service_account(
                        role_id,
                        &models::AssignRoleToServiceAccountRequest {
                            service_account_id: subject_id,
                            inherit,
                            resource_id,
                            tenant_scope,
                        },
                    )
                    .await
            }
        }
    }

    /// [`Self::unassign`] for `apply` (contract 1.75, S2-R6): AXIAM's own
    /// `404` says the assignment the plan wanted gone is not there, so the step
    /// is done and this answers `false`. Every other error is returned, a `404`
    /// without the `not_found` body (a proxy's or an ingress's) included. Its
    /// error code is `not_found` whatever is missing and its message is not for
    /// branching (§36.4), so an unknown role or subject is not told apart;
    /// either way nothing is left to remove.
    async fn unassign_for_plan(
        &self,
        kind: Subject,
        role_id: Uuid,
        subject_id: Uuid,
        resource_id: Option<Uuid>,
    ) -> Result<bool, AxiamError> {
        match self.unassign(kind, role_id, subject_id, resource_id).await {
            Ok(()) => Ok(true),
            Err(error) if error.is_not_found() && error.error_code() == Some("not_found") => {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// `roles.unassign_from_*`. The resource names *which* assignment: none
    /// removes the tenant-wide one specifically.
    async fn unassign(
        &self,
        kind: Subject,
        role_id: Uuid,
        subject_id: Uuid,
        resource_id: Option<Uuid>,
    ) -> Result<(), AxiamError> {
        let roles = self.client.roles();
        let resource = resource_id.map(|r| r.to_string());
        let resource = resource.as_deref();
        match kind {
            Subject::Group => {
                roles
                    .unassign_from_group(role_id, subject_id, resource)
                    .await
            }
            Subject::User => {
                roles
                    .unassign_from_user(role_id, subject_id, resource)
                    .await
            }
            Subject::ServiceAccount => {
                roles
                    .unassign_from_service_account(role_id, subject_id, resource)
                    .await
            }
        }
    }
}

/// What a step produced, when it produced more than "done".
enum Done {
    Plain,
    /// §27.5 rule 5: the one-time secret travels on the outcome.
    ServiceAccount(Box<models::ServiceAccountCreatedResponse>),
}

/// How a step failed.
enum StepError {
    Plain(AxiamError),
    /// A grant `Update` whose new grant failed after the old one was revoked.
    GrantLost(AxiamError),
    /// A binding `Update` whose unassign found nothing to remove and whose
    /// assign then failed.
    NothingHeld(AxiamError),
    /// A binding `Update` whose re-assignment failed, and what restoring the
    /// previous binding did. Boxed: two errors side by side would make every
    /// step's `Result` carry them inline (clippy `result_large_err`).
    Rebind(Box<RebindFailure>),
}

/// Whether the answer to an assign says that the subject holds the binding: it
/// was made, or the server already had it.
fn holds_binding(assigned: &Result<(), AxiamError>) -> bool {
    assigned
        .as_ref()
        .map_or_else(AxiamError::is_conflict, |()| true)
}

/// §27.6.1 (contract 1.76): nobody receives the result of the pair any more, and
/// it ended without the binding in place, or without knowing. Names what was
/// bound and nothing else (§7).
fn report_lost_binding(kind: Subject, role_id: Uuid, subject_id: Uuid, resource_id: Option<Uuid>) {
    tracing::error!(
        target: "axiam_sdk::manifest",
        role_id = %role_id,
        subject_kind = ?kind,
        subject_id = %subject_id,
        resource_id = %resource_id.map_or_else(|| "none".to_owned(), |id| id.to_string()),
        "apply was dropped and its role rebind ended without the binding in place, or without \
         knowing: run plan, and look before the next apply"
    );
}

/// The grant body; an empty scope list is the whole resource and is omitted.
fn grant_request(
    permission_id: Uuid,
    effect: Option<models::PermissionEffect>,
    scope_ids: Vec<Uuid>,
) -> models::GrantPermissionRequest {
    models::GrantPermissionRequest {
        permission_id,
        effect,
        scope_ids: (!scope_ids.is_empty()).then_some(scope_ids),
    }
}

/// [`report_lost_binding`], for a grant: the role may hold neither grant.
fn report_lost_grant(role_id: Uuid, permission_id: Uuid) {
    tracing::error!(
        target: "axiam_sdk::manifest",
        role_id = %role_id,
        permission_id = %permission_id,
        "apply was dropped and its grant update ended without the grant in place, or without \
         knowing: run plan, and look before the next apply"
    );
}

/// The two results a failed binding `Update` reports (§27.6.1 item 2).
struct RebindFailure {
    error: AxiamError,
    restore: Result<(), AxiamError>,
}

impl From<AxiamError> for StepError {
    fn from(error: AxiamError) -> Self {
        StepError::Plain(error)
    }
}

/// Resolve a manifest key to the id an earlier step recorded.
///
/// A miss here is an SDK bug, not a user error — validation already rejected
/// dangling references, and the plan orders producers before consumers — so it
/// says so rather than blaming the manifest.
fn lookup(map: &HashMap<String, Uuid>, key: &str, kind: &str) -> Result<Uuid, AxiamError> {
    map.get(key).copied().ok_or_else(|| {
        AxiamError::network(format!(
            "internal: {kind} key {key:?} was consumed before the step that creates it ran"
        ))
    })
}
