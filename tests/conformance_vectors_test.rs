//! CONTRACT.md §34.21 (contract 1.77): every case of every group of
//! `testdata/conformance-vectors.json` that binds this SDK, through its public entry points.
//! The file is vendored unchanged; its keys are test keys and nothing of it is shipped.
//! An unknown group or `expect` value fails the test.

#![cfg(feature = "rest")]
#![allow(clippy::too_many_lines)]

mod management_support;

use std::sync::LazyLock;
use std::time::Duration;

use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use management_support::logged_in_client;

/// Read at run time, so that no test key or token is compiled into an artifact.
static VECTORS: LazyLock<Value> = LazyLock::new(|| {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/conformance-vectors.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("read the vectors"))
        .expect("the vectors are JSON")
});

fn group(name: &str) -> &'static Value {
    &VECTORS["groups"][name]
}

fn cases(name: &str) -> &'static [Value] {
    group(name)["cases"].as_array().expect("cases")
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("no string {key} in {value}"))
}

#[test]
fn every_group_is_known() {
    // `reactor_events` runs here and, whole, in `src/amqp/reactor/runtime.rs`, which is where
    // the consumer loop is.
    const KNOWN: [&str; 13] = [
        "jws",
        "dpop_algorithms",
        "url_policy",
        "authz_limits",
        "manifest_grants",
        "reactor_events",
        "management_ids",
        "second_factor",
        "introspection",
        "possession",
        "revocation_feed",
        "guard_input",
        "mailed_links",
    ];
    assert_eq!(VECTORS["contract"], json!("1.77"));
    for name in VECTORS["groups"].as_object().expect("groups").keys() {
        assert!(KNOWN.contains(&name.as_str()), "unknown group {name}");
    }
}

// ---------------------------------------------------------------------------
// manifest_grants (§27.6.1 item 5)
// ---------------------------------------------------------------------------

mod manifest_grants {
    use super::*;
    use axiam_sdk::management::manifest::{
        Change, GrantSpec, ManagementManifest, Outcome, PermissionSpec, ResourceSpec, RoleSpec,
        ScopeSpec, Target,
    };
    use axiam_sdk::management::models::PermissionEffect;
    use management_support::{EXAMPLE_ID, TENANT_ID};

    const NOW: &str = "2026-08-26T00:00:00Z";

    fn page(items: Vec<Value>) -> ResponseTemplate {
        let total = items.len();
        ResponseTemplate::new(200)
            .set_body_json(json!({"items": items, "total": total, "offset": 0, "limit": 200}))
    }

    async fn get(server: &MockServer, route: String, answer: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(answer)
            .mount(server)
            .await;
    }

    async fn run(case: &Value, drop_apply: bool) {
        let shared = group("manifest_grants");
        let (role_id, permission_id) = (text(shared, "role_id"), text(shared, "permission_id"));
        let scope_ids = &shared["scopes"];
        let name = text(case, "name");
        let server = MockServer::start().await;
        let client = logged_in_client(&server).await;

        let permission = json!({
            "id": permission_id, "tenant_id": TENANT_ID, "action": "document:read",
            "description": "Read", "created_at": NOW, "updated_at": NOW,
        });
        let resource = json!({
            "id": EXAMPLE_ID, "tenant_id": TENANT_ID, "name": "documents",
            "resource_type": "collection", "parent_id": null, "metadata": {},
            "created_at": NOW, "updated_at": NOW,
        });
        let scopes: Vec<Value> = ["read", "write"]
            .iter()
            .map(|s| {
                json!({"id": scope_ids[s], "tenant_id": TENANT_ID, "resource_id": EXAMPLE_ID,
                       "name": s, "description": s, "created_at": NOW, "updated_at": NOW})
            })
            .collect();
        let role = json!({
            "id": role_id, "tenant_id": TENANT_ID, "name": "Editor", "description": "Edits",
            "is_global": false, "created_at": NOW, "updated_at": NOW,
        });
        let held: Vec<Value> = match &case["held"] {
            Value::Null => Vec::new(),
            held => vec![
                json!({"effect": held["effect"], "scope_ids": held["scope_ids"],
                                "scopes": [], "permission": permission}),
            ],
        };
        get(&server, "/api/v1/resources".into(), page(vec![resource])).await;
        get(
            &server,
            format!("/api/v1/resources/{EXAMPLE_ID}/scopes"),
            ResponseTemplate::new(200).set_body_json(scopes),
        )
        .await;
        get(
            &server,
            "/api/v1/permissions".into(),
            page(vec![permission.clone()]),
        )
        .await;
        get(&server, "/api/v1/roles".into(), page(vec![role])).await;
        get(&server, "/api/v1/groups".into(), page(vec![])).await;
        get(&server, "/api/v1/users".into(), page(vec![])).await;
        let grants = format!("/api/v1/roles/{role_id}/permissions");
        get(
            &server,
            grants.clone(),
            ResponseTemplate::new(200).set_body_json(held),
        )
        .await;
        for list in ["users", "groups"] {
            get(
                &server,
                format!("/api/v1/roles/{role_id}/{list}"),
                ResponseTemplate::new(200).set_body_json(json!([])),
            )
            .await;
        }
        for request in case["requests"].as_array().unwrap() {
            let status = request["answer"].as_u64().unwrap() as u16;
            let error = match status {
                404 => "not_found",
                _ => "authorization_denied",
            };
            let answer = match status {
                204 => ResponseTemplate::new(204),
                _ => ResponseTemplate::new(status)
                    .set_body_json(json!({"error": error, "message": "refused"})),
            };
            let answer = if drop_apply && request["method"] == json!("DELETE") {
                answer.set_delay(Duration::from_millis(300))
            } else {
                answer
            };
            Mock::given(method(text(request, "method")))
                .and(path(text(request, "path")))
                .respond_with(answer)
                .mount(&server)
                .await;
        }

        let stated = &case["stated"];
        let mut grant = GrantSpec::allow("read");
        grant.effect = stated["effect"].as_str().map(|effect| match effect {
            "allow" => PermissionEffect::Allow,
            "deny" => PermissionEffect::Deny,
            other => panic!("{name}: unknown effect {other}"),
        });
        if let Some(scopes) = stated["scopes"].as_array() {
            grant = grant.scoped_to(scopes.iter().map(|s| s.as_str().unwrap()));
        }
        let manifest = ManagementManifest::new()
            .with_resource(
                ResourceSpec::new("docs", "documents", "collection")
                    .with_scope(ScopeSpec::new("read", "read", "read"))
                    .with_scope(ScopeSpec::new("write", "write", "write")),
            )
            .with_permission(PermissionSpec::new("read", "document:read", "Read"))
            .with_role(RoleSpec::new("editor", "Editor", "Edits").granting(grant));

        let plan = client.manifest().plan(&manifest).await.expect("plan");
        let planned = plan
            .actions
            .iter()
            .find(|a| a.target == Target::RoleGrant)
            .expect("a grant action");
        let expected = match text(case, "plan") {
            "NoChange" => Change::NoChange,
            "Update" => Change::Update,
            "Create" => Change::Create,
            other => panic!("{name}: unknown plan {other}"),
        };
        assert_eq!(planned.change, expected, "{name}: {}", planned.summary);

        if drop_apply {
            let running = client.clone();
            let apply = tokio::spawn(async move { running.manifest().apply(&manifest).await });
            while !writes(&server, &grants)
                .await
                .iter()
                .any(|w| w.0.starts_with("DELETE"))
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            apply.abort();
            assert!(apply.await.unwrap_err().is_cancelled());
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let sent = writes(&server, &grants).await;
            assert!(
                sent.iter().any(|w| w.0.starts_with("POST")),
                "{name}: {sent:?}"
            );
            return;
        }

        let report = client.manifest().apply(&manifest).await.expect("apply");
        let outcome = report
            .steps
            .iter()
            .find(|(a, _)| a.target == Target::RoleGrant)
            .map(|(_, o)| o)
            .expect("a grant outcome");

        let sent = writes(&server, &grants).await;
        let wanted = case["requests"].as_array().unwrap();
        assert_eq!(sent.len(), wanted.len(), "{name}: {sent:?}");
        for ((line, body), request) in sent.iter().zip(wanted) {
            let expected_line = format!("{} {}", text(request, "method"), text(request, "path"));
            assert_eq!(line, &expected_line, "{name}");
            if let Some(expected) = request.get("body") {
                assert_eq!(normalized(body), normalized(expected), "{name}");
            }
        }
        match text(case, "role_holds") {
            "held" => assert!(
                matches!(outcome, Outcome::Unchanged | Outcome::Failed(_)),
                "{name}: {outcome:?}"
            ),
            "stated" => assert!(
                matches!(outcome, Outcome::Updated | Outcome::Created),
                "{name}: {outcome:?}"
            ),
            "neither" => assert!(
                matches!(outcome, Outcome::GrantUpdateFailed { .. }),
                "{name}: {outcome:?}"
            ),
            other => panic!("{name}: unknown role_holds {other}"),
        }

        // §27.9: with the server holding what was sent, a second plan is all NoChange.
        if matches!(text(case, "role_holds"), "stated") {
            let (_, body) = sent.last().expect("a grant was sent");
            Mock::given(method("GET"))
                .and(path(grants))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
                    "effect": body["effect"].as_str().unwrap_or("allow"),
                    "scope_ids": body["scope_ids"].as_array().cloned().unwrap_or_default(),
                    "scopes": [], "permission": permission,
                }])))
                .with_priority(1)
                .mount(&server)
                .await;
            let again = client.manifest().plan(&manifest).await.expect("plan");
            let grant = again.actions.iter().find(|a| a.target == Target::RoleGrant);
            assert_eq!(grant.map(|a| a.change), Some(Change::NoChange), "{name}");
        }
    }

    /// The writes made on the role's grants, as `VERB path` and the JSON body.
    async fn writes(server: &MockServer, grants: &str) -> Vec<(String, Value)> {
        server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.url.path().starts_with(grants) && r.method.as_str() != "GET")
            .map(|r| {
                (
                    format!("{} {}", r.method.as_str(), r.url.path()),
                    serde_json::from_slice(&r.body).unwrap_or(Value::Null),
                )
            })
            .collect()
    }

    /// §27.6.1: once the revoke has been sent, a dropped `apply` still grants.
    #[tokio::test]
    async fn a_dropped_apply_still_grants_after_its_revoke() {
        let case = cases("manifest_grants")
            .iter()
            .find(|c| c["name"] == json!("allow_to_deny"))
            .unwrap();
        run(case, true).await;
    }

    /// `scope_ids` as a set, omitted is empty, an omitted effect is allow (the group's note).
    fn normalized(body: &Value) -> (String, String, Vec<String>) {
        let mut scopes: Vec<String> = body["scope_ids"]
            .as_array()
            .map(|a| a.iter().map(|s| s.as_str().unwrap().to_owned()).collect())
            .unwrap_or_default();
        scopes.sort();
        (
            body["permission_id"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            body["effect"].as_str().unwrap_or("allow").to_owned(),
            scopes,
        )
    }

    #[tokio::test]
    async fn manifest_grants_vectors() {
        for case in cases("manifest_grants") {
            // `GrantSpec::scopes` is a `Vec`: an empty list is "not stated" (§27.6.1 item 5).
            match case["needs"].as_str() {
                None | Some("scopes") => run(case, false).await,
                Some("an empty list that differs from none") => {}
                Some(other) => panic!("unknown needs {other}"),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// reactor_events (§22.2, §22.3): the verifier. The loop, the tenant and the nonce
// are `src/amqp/reactor/runtime.rs`, `conformance_reactor_events`.
// ---------------------------------------------------------------------------

#[cfg(feature = "amqp")]
mod reactor_events {
    use super::*;
    use axiam_sdk::amqp::reactor::verify_event_bytes;
    use base64::Engine;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn reactor_events_vectors() {
        let shared = group("reactor_events");
        let key = hex(text(shared, "subkey_hex"));
        let now = chrono::DateTime::from_timestamp(shared["now"].as_i64().unwrap(), 0).unwrap();
        for case in cases("reactor_events") {
            let name = text(case, "name");
            let mut body = Vec::new();
            for part in case["body_parts"].as_array().unwrap() {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(text(part, "b64"))
                    .unwrap();
                for _ in 0..part["repeat"].as_u64().unwrap() {
                    body.extend_from_slice(&bytes);
                }
            }
            let verified = verify_event_bytes(&body, &key, now, chrono::Duration::seconds(300));
            match (text(case, "expect"), case["refused_at"].as_str()) {
                ("handle", _) => assert!(verified.is_ok(), "{name}: {verified:?}"),
                // The runtime's checks: the message itself is sound.
                ("refuse", Some("tenant" | "nonce")) => {
                    assert!(verified.is_ok(), "{name}: {verified:?}");
                }
                ("refuse", _) => assert!(verified.is_err(), "{name} was accepted"),
                (other, _) => panic!("{name}: unknown expect {other}"),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// revocation_feed (§10.4 rule 3)
// ---------------------------------------------------------------------------

mod revocation_feed {
    use super::*;
    use axiam_sdk::token::revocation::RevocationFeed;

    async fn answer(server: &MockServer, status: u16, body: &str) {
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/oauth2/revocations"))
            .respond_with(ResponseTemplate::new(status).set_body_raw(body, "application/json"))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn revocation_feed_vectors() {
        let held_sid = text(group("revocation_feed"), "held_sid");
        let held = json!({"alg": "SHA-256", "issued_at": 1_798_761_600_i64, "ttl": 900,
                          "revoked": [RevocationFeed::entry_for(held_sid)]})
        .to_string();
        for case in cases("revocation_feed") {
            let name = text(case, "name");
            match text(case, "set") {
                "replaced" | "kept" => {}
                other => panic!("{name}: unknown set {other}"),
            }
            let server = MockServer::start().await;
            answer(&server, 200, &held).await;
            let base = url::Url::parse(&server.uri()).unwrap();
            let feed = RevocationFeed::new(reqwest::Client::new(), &base).unwrap();
            feed.refresh().await;
            assert!(feed.is_revoked(held_sid).await, "{name}: the held set");
            answer(
                &server,
                case["status"].as_u64().unwrap() as u16,
                text(case, "body"),
            )
            .await;
            feed.refresh().await;
            for sid in case["revoked"].as_array().unwrap() {
                assert!(
                    feed.is_revoked(sid.as_str().unwrap()).await,
                    "{name}: {sid}"
                );
            }
            for sid in case["admitted"].as_array().unwrap() {
                assert!(
                    !feed.is_revoked(sid.as_str().unwrap()).await,
                    "{name}: {sid}"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// jws (§12.4 rules 1 and 2, §10.1 rule 1, §12.7.3 rule 1, §32.7 step 3)
// ---------------------------------------------------------------------------

mod jws {
    use super::*;
    use axiam_sdk::client::AxiamClient;
    use axiam_sdk::oidc::{OidcConfiguration, OidcExchangeParams};
    use axiam_sdk::ssf::{SsfKeySource, SsfReceiver, SsfReceiverConfig};
    use axiam_sdk::token::JwksVerifier;
    use axiam_sdk::{AxiamError, IdTokenFailureReason, Sensitive};
    use std::time::{Duration, UNIX_EPOCH};

    async fn mount(server: &MockServer, verb: &str, at: &str, body: Value) {
        Mock::given(method(verb))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(server)
            .await;
    }

    /// The signature and the claims of a vector are for `now`; the verifiers read the real
    /// clock. An expiry is reached only after the signature passed, so it counts as accepted.
    fn only_expired(err: &AxiamError) -> bool {
        err.id_token_failure_reason() == Some(IdTokenFailureReason::TokenExpired)
            || err.to_string().ends_with("token expired")
    }

    #[tokio::test]
    async fn jws_vectors() {
        let shared = group("jws");
        let (issuer, now) = (text(shared, "issuer"), shared["now"].as_u64().unwrap());
        for case in cases("jws") {
            let (name, token) = (text(case, "name"), text(case, "token"));
            let accept = match text(case, "expect") {
                "accept" => true,
                "refuse" => false,
                other => panic!("{name}: unknown expect {other}"),
            };
            let kind = text(case, "kind");
            let server = MockServer::start().await;
            let base = url::Url::parse(&server.uri()).unwrap();
            mount(&server, "GET", "/oauth2/jwks", case["jwks"].clone()).await;
            let configuration = json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{base}oauth2/authorize"),
                "token_endpoint": format!("{base}oauth2/token"),
                "userinfo_endpoint": format!("{base}oauth2/userinfo"),
                "jwks_uri": format!("{base}oauth2/jwks"),
                "revocation_endpoint": format!("{base}oauth2/revoke"),
                "introspection_endpoint": format!("{base}oauth2/introspect"),
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["EdDSA"],
                "scopes_supported": ["openid"],
                "token_endpoint_auth_methods_supported": ["client_secret_post"],
                "claims_supported": ["sub"],
                "grant_types_supported": ["authorization_code"],
            });
            let client = AxiamClient::builder()
                .base_url(server.uri())
                .unwrap()
                .tenant_id(text(shared, "tenant_id").parse().unwrap())
                .oidc_client_id(text(&shared["audience"], "id_token"))
                .build()
                .unwrap();

            let outcome: Result<(), AxiamError> = match kind {
                "access_token" => {
                    let verifier = JwksVerifier::new(reqwest::Client::new(), &base)
                        .unwrap()
                        .expect_tenant_id(text(shared, "tenant_id").parse().unwrap())
                        .expect_issuer(issuer)
                        .expect_audience(text(&shared["audience"], kind));
                    // The signature-only primitive is no guard and keeps its documented
                    // single-key fallback for a token without a `kid` (§10.1 rule 12).
                    if name != "eddsa_no_kid" {
                        let unchecked = verifier.verify_signature_only_unchecked(token).await;
                        assert_eq!(unchecked.is_ok(), accept, "{name}: {unchecked:?}");
                    }
                    verifier.verify(token).await.map(drop)
                }
                "id_token" => {
                    let discovery = "/.well-known/openid-configuration";
                    mount(&server, "GET", discovery, configuration).await;
                    let answer = json!({"access_token": "a", "token_type": "Bearer",
                                        "expires_in": 900, "id_token": token});
                    mount(&server, "POST", "/oauth2/token", answer).await;
                    client
                        .oidc_exchange(OidcExchangeParams {
                            code: "code".into(),
                            code_verifier: Sensitive::new("verifier".into()),
                            redirect_uri: "https://app.example.test/callback".into(),
                            nonce: text(shared, "nonce").into(),
                            tenant_id: None,
                            configuration: None,
                        })
                        .await
                        .map(drop)
                }
                "logout_token" => {
                    let configuration: OidcConfiguration =
                        serde_json::from_value(configuration).unwrap();
                    client
                        .verify_logout_token(token, &configuration)
                        .await
                        .map(drop)
                }
                "set" => {
                    let config = SsfReceiverConfig::new(
                        issuer,
                        text(&shared["audience"], kind),
                        SsfKeySource::JwksUri(format!("{base}oauth2/jwks")),
                    );
                    SsfReceiver::new(&client, config)
                        .unwrap()
                        .with_clock(move || UNIX_EPOCH + Duration::from_secs(now))
                        .verify_set(token)
                        .await
                        .map(drop)
                }
                other => panic!("{name}: unknown kind {other}"),
            };
            match outcome {
                Ok(()) => assert!(accept, "{name}: accepted"),
                Err(err) => assert_eq!(only_expired(&err), accept, "{name}: {err}"),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// dpop_algorithms (§21.7.2 checks 2, 3 and 8)
// ---------------------------------------------------------------------------

mod dpop_algorithms {
    use super::*;
    use axiam_sdk::token::{DpopRequest, InMemoryJtiStore, verify_dpop_proof};

    #[test]
    fn dpop_algorithms_vectors() {
        let shared = group("dpop_algorithms");
        for case in cases("dpop_algorithms") {
            let name = text(case, "name");
            let mut request = DpopRequest::new(
                text(shared, "method"),
                text(shared, "url"),
                text(shared, "access_token"),
            );
            request.now_unix = shared["now"].as_u64();
            let store = InMemoryJtiStore::new();
            let outcome = verify_dpop_proof(text(case, "proof"), &request, &store);
            match text(case, "expect") {
                "accept" => assert_eq!(outcome.unwrap(), text(case, "jkt"), "{name}"),
                "refuse" => assert!(outcome.is_err(), "{name}"),
                other => panic!("{name}: unknown expect {other}"),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// url_policy (§6): every option that takes an address
// ---------------------------------------------------------------------------

mod url_policy {
    use super::*;
    use axiam_sdk::client::AxiamClient;
    use axiam_sdk::ssf::{SsfKeySource, SsfReceiver, SsfReceiverConfig};
    use axiam_sdk::token::JwksVerifier;
    use axiam_sdk::token::revocation::RevocationFeed;

    #[tokio::test]
    async fn url_policy_vectors() {
        let client = AxiamClient::builder()
            .base_url("https://iam.example.test")
            .unwrap()
            .tenant_id(uuid::Uuid::new_v4())
            .build()
            .unwrap();
        for case in cases("url_policy") {
            let address = text(case, "url");
            let accept = match text(case, "expect") {
                "accept" => true,
                "refuse" => false,
                other => panic!("{address}: unknown expect {other}"),
            };
            let check = |option: &str, ok: bool| assert_eq!(ok, accept, "{option}: {address:?}");
            check("base_url", AxiamClient::builder().base_url(address).is_ok());
            for keys in [SsfKeySource::JwksUri, SsfKeySource::DiscoveryUrl] {
                let config = SsfReceiverConfig::new("i", "a", keys(address.into()));
                check("SSF key source", SsfReceiver::new(&client, config).is_ok());
            }
            // These two take a parsed URL, so a text that is none never reaches them.
            if let Ok(url) = url::Url::parse(address)
                && (accept || url.scheme() != "https")
            {
                let http = reqwest::Client::new();
                check(
                    "JwksVerifier",
                    JwksVerifier::new(http.clone(), &url).is_ok(),
                );
                check("RevocationFeed", RevocationFeed::new(http, &url).is_ok());
            }
            #[cfg(feature = "grpc")]
            check(
                "gRPC target",
                axiam_sdk::grpc::channel::build_channel(address, &Default::default()).is_ok(),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// introspection (§12.1)
// ---------------------------------------------------------------------------

mod introspection {
    use super::*;
    use axiam_sdk::Sensitive;
    use axiam_sdk::client::AxiamClient;
    use axiam_sdk::oidc::IntrospectParams;

    #[tokio::test]
    async fn introspection_vectors() {
        for case in cases("introspection") {
            let name = text(case, "name");
            let server = MockServer::start().await;
            let base = server.uri();
            let discovery = json!({
                "issuer": base, "jwks_uri": format!("{base}/oauth2/jwks"),
                "authorization_endpoint": format!("{base}/oauth2/authorize"),
                "token_endpoint": format!("{base}/oauth2/token"),
                "userinfo_endpoint": format!("{base}/oauth2/userinfo"),
                "revocation_endpoint": format!("{base}/oauth2/revoke"),
                "introspection_endpoint": format!("{base}/oauth2/introspect"),
                "response_types_supported": ["code"], "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["EdDSA"], "scopes_supported": [],
                "token_endpoint_auth_methods_supported": [], "claims_supported": [],
                "grant_types_supported": [],
            });
            Mock::given(method("GET"))
                .and(path("/.well-known/openid-configuration"))
                .respond_with(ResponseTemplate::new(200).set_body_json(discovery))
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/oauth2/introspect"))
                .respond_with(ResponseTemplate::new(200).set_body_json(case["body"].clone()))
                .mount(&server)
                .await;
            let client = AxiamClient::builder()
                .base_url(&base)
                .unwrap()
                .tenant_id(uuid::Uuid::new_v4())
                .oidc_client_id("portal")
                .oidc_client_secret(uuid::Uuid::new_v4().to_string())
                .build()
                .unwrap();
            let result = client
                .introspect(IntrospectParams {
                    token: Sensitive::new("t".into()),
                    token_type_hint: None,
                    tenant_id: None,
                    configuration: None,
                })
                .await
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            // The three members as the result holds them; `None` is left out.
            let mut seen = serde_json::Map::new();
            if let Some(cnf) = &result.cnf {
                seen.insert("cnf".into(), serde_json::to_value(cnf).unwrap());
            }
            if let Some(aud) = &result.aud {
                seen.insert("aud".into(), json!(aud));
            }
            if let Some(permissions) = &result.permissions {
                seen.insert(
                    "permissions".into(),
                    serde_json::to_value(permissions).unwrap(),
                );
            }
            assert_eq!(&Value::Object(seen), &case["present"], "{name}");
            for absent in case["absent"].as_array().unwrap() {
                assert!(case["present"].get(absent.as_str().unwrap()).is_none());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// possession (§10.3 rule 5), over the gRPC `verify_possession`
// ---------------------------------------------------------------------------

#[cfg(feature = "grpc")]
mod possession {
    use super::*;
    use axiam_sdk::Sensitive;
    use axiam_sdk::grpc::r#gen::token_service_server::{TokenService, TokenServiceServer};
    use axiam_sdk::grpc::r#gen::{
        CnfClaim, IntrospectTokenRequest, IntrospectTokenResponse, ValidateTokenRequest,
        ValidateTokenResponse,
    };
    use axiam_sdk::grpc::{GrpcChannelConfig, TokenGrpcClient, build_channel};
    use axiam_sdk::token::{PresentedProofs, TokenManager};
    use tonic::transport::Server;
    use tonic::transport::server::TcpIncoming;
    use tonic::{Request, Response, Status};

    struct Stub(Value);

    impl Stub {
        fn cnf(&self) -> Option<CnfClaim> {
            let cnf = self.0.get("cnf")?;
            let member = |name: &str| cnf[name].as_str().unwrap_or_default().to_owned();
            Some(CnfClaim {
                x5t_s256: member("x5t#S256"),
                jkt: member("jkt"),
            })
        }
    }

    #[tonic::async_trait]
    impl TokenService for Stub {
        async fn validate_token(
            &self,
            _: Request<ValidateTokenRequest>,
        ) -> Result<Response<ValidateTokenResponse>, Status> {
            if self.0.is_null() {
                return Err(Status::unavailable("no verdict"));
            }
            Ok(Response::new(ValidateTokenResponse {
                valid: self.0["valid"].as_bool().unwrap(),
                cnf: self.cnf(),
                ..Default::default()
            }))
        }

        async fn introspect_token(
            &self,
            _: Request<IntrospectTokenRequest>,
        ) -> Result<Response<IntrospectTokenResponse>, Status> {
            if self.0.is_null() {
                return Err(Status::unavailable("no verdict"));
            }
            Ok(Response::new(IntrospectTokenResponse {
                active: self.0["valid"].as_bool().unwrap(),
                cnf: self.cnf(),
                ..Default::default()
            }))
        }
    }

    #[tokio::test]
    async fn possession_vectors() {
        for case in cases("possession") {
            let name = text(case, "name");
            let accept = match text(case, "expect") {
                "accept" => true,
                "refuse" => false,
                other => panic!("{name}: unknown expect {other}"),
            };
            let incoming = TcpIncoming::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = format!("http://{}", incoming.local_addr().unwrap());
            let stub = Stub(case["verdict"].clone());
            tokio::spawn(
                Server::builder()
                    .add_service(TokenServiceServer::new(stub))
                    .serve_with_incoming(incoming),
            );
            let manager = std::sync::Arc::new(TokenManager::new());
            let caller = Sensitive::new("caller".to_string());
            manager.set_tokens(caller, None, None, None).await;
            let client = TokenGrpcClient::new(
                build_channel(&address, &GrpcChannelConfig::default()).unwrap(),
                manager,
                uuid::Uuid::new_v4(),
                std::sync::Arc::new(|_| Box::pin(async { unreachable!("no refresh") })),
            );
            let proofs = PresentedProofs {
                certificate_thumbprint: case["proofs"]["x5t#S256"].as_str(),
                dpop_thumbprint: case["proofs"]["jkt"].as_str(),
            };
            let token = Sensitive::new("t".into());
            let validated = match client.validate_token(&token).await {
                Ok(v) => v.verify_possession(proofs).is_ok(),
                Err(_) => false,
            };
            assert_eq!(validated, accept, "{name}: validate_token");
            let introspected = match client.introspect_token(&token).await {
                Ok(v) => v.verify_possession(proofs).is_ok(),
                Err(_) => false,
            };
            assert_eq!(introspected, accept, "{name}: introspect_token");
        }
    }
}

// ---------------------------------------------------------------------------
// authz_limits (§11.2 rule 15)
// ---------------------------------------------------------------------------

mod authz_limits {
    use super::*;
    use axiam_sdk::rest::authz::AccessCheckRequest;
    use wiremock::{Request, Respond};

    /// One allowing decision per check, as the server answers a batch.
    struct OnePerCheck;

    impl Respond for OnePerCheck {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let results: Vec<Value> = body["checks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| json!({"allowed": true, "reason": c["action"]}))
                .collect();
            ResponseTemplate::new(200).set_body_json(json!({ "results": results }))
        }
    }

    #[tokio::test]
    async fn authz_limits_batches() {
        for case in group("authz_limits")["batches"].as_array().unwrap() {
            let items = case["items"].as_u64().unwrap() as usize;
            let server = MockServer::start().await;
            let client = logged_in_client(&server).await;
            Mock::given(method("POST"))
                .and(path("/api/v1/authz/check/batch"))
                .respond_with(OnePerCheck)
                .mount(&server)
                .await;
            let checks = (0..items)
                .map(|i| AccessCheckRequest::new(format!("a{i}"), uuid::Uuid::nil()))
                .collect();
            let decisions = client.batch_check(checks).await.unwrap();
            let sizes: Vec<u64> = server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|r| r.url.path() == "/api/v1/authz/check/batch")
                .map(|r| {
                    let body: Value = serde_json::from_slice(&r.body).unwrap();
                    body["checks"].as_array().unwrap().len() as u64
                })
                .collect();
            assert_eq!(json!(sizes), case["split_into"], "{items} items");
            let order: Vec<_> = decisions.iter().filter_map(|d| d.reason.clone()).collect();
            let asked: Vec<_> = (0..items).map(|i| format!("a{i}")).collect();
            assert_eq!(order, asked);
        }
    }

    /// This SDK leaves an over-long name to the server, which answers `400`.
    #[tokio::test]
    async fn authz_limits_names() {
        let max = group("authz_limits")["max_name_bytes"].as_u64().unwrap() as usize;
        for case in cases("authz_limits") {
            let value = text(case, "value");
            let refused = match text(case, "expect") {
                "accept" => false,
                "refuse" => true,
                other => panic!("unknown expect {other}"),
            };
            assert_eq!(value.len() > max, refused);
            let server = MockServer::start().await;
            let client = logged_in_client(&server).await;
            let answer = if refused {
                ResponseTemplate::new(400).set_body_json(json!({"error": "validation_error"}))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({"allowed": true}))
            };
            Mock::given(method("POST"))
                .and(path("/api/v1/authz/check"))
                .respond_with(answer)
                .expect(1)
                .mount(&server)
                .await;
            let outcome = client.check_access(value, uuid::Uuid::nil(), None).await;
            assert_eq!(outcome.is_err(), refused, "{case}");
            let sent = server.received_requests().await.unwrap();
            let body: Value = serde_json::from_slice(&sent.last().unwrap().body).unwrap();
            assert_eq!(body["action"], json!(value), "never cut");
        }
    }
}

// ---------------------------------------------------------------------------
// management_ids (§27.4 rule 2)
// ---------------------------------------------------------------------------

/// Every management operation takes its ids as `uuid::Uuid`, so no other text
/// reaches a request there. The place where this SDK reads an id from text is
/// the guard's resource id.
#[cfg(feature = "actix")]
mod management_ids {
    use super::*;
    use actix_web::test::TestRequest;
    use axiam_sdk::middleware::{resource_from_path, resource_from_static};

    #[test]
    fn management_ids_vectors() {
        for case in cases("management_ids") {
            let value = text(case, "value");
            let accepted = match text(case, "expect") {
                "accept" => true,
                "refuse" => false,
                other => panic!("unknown expect {other}"),
            };
            assert_eq!(resource_from_static(value).is_ok(), accepted, "{value:?}");
            let request = TestRequest::default()
                .param("id", value.to_string())
                .to_http_request();
            assert_eq!(
                resource_from_path(&request, "id").is_ok(),
                accepted,
                "{value:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// second_factor (§2, §5.2 rule 4)
// ---------------------------------------------------------------------------

mod second_factor {
    use super::*;
    use axiam_sdk::rest::{LinkProof, SecondFactorProof};
    use axiam_sdk::{AuthzKind, AxiamError, Sensitive};

    #[tokio::test]
    async fn second_factor_vectors() {
        const CONFIRM: &str = "/api/v1/auth/mfa/confirm";
        for case in cases("second_factor") {
            let name = text(case, "name");
            let server = MockServer::start().await;
            let client = logged_in_client(&server).await;
            let status = case["status"].as_u64().unwrap() as u16;
            Mock::given(method("POST"))
                .and(path(CONFIRM))
                .respond_with(ResponseTemplate::new(status).set_body_json(case["body"].clone()))
                .mount(&server)
                .await;
            let err = client.mfa_confirm("123456", None).await.unwrap_err();
            match text(case, "expect") {
                "SecondFactorRequired" => assert!(
                    matches!(
                        err,
                        AxiamError::Authz {
                            kind: AuthzKind::SecondFactorRequired,
                            ..
                        }
                    ),
                    "{name}: {err:?}"
                ),
                "AuthzError" => assert!(
                    matches!(
                        err,
                        AxiamError::Authz {
                            kind: AuthzKind::Denied,
                            ..
                        }
                    ),
                    "{name}: {err:?}"
                ),
                "AuthError" => assert!(matches!(err, AxiamError::Auth { .. }), "{name}: {err:?}"),
                other => panic!("unknown expect {other}"),
            }
            // One request, and the client is still signed in: the repeated
            // call is sent, with both proofs.
            let proof = LinkProof::password(Sensitive::new("pw".into()));
            let factor = SecondFactorProof::totp(Sensitive::new("654321".into()));
            let _ = client
                .mfa_confirm_with_proof("123456", Some(&proof), Some(&factor))
                .await;
            let sent: Vec<Value> = server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|r| r.url.path() == CONFIRM)
                .map(|r| serde_json::from_slice(&r.body).unwrap())
                .collect();
            assert_eq!(
                sent,
                [
                    json!({"totp_code": "123456"}),
                    json!({"totp_code": "123456", "current_password": "pw",
                           "factor_proof": {"totp_code": "654321"}}),
                ],
                "{name}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// guard_input (§11.2 rule 16)
// ---------------------------------------------------------------------------

#[cfg(feature = "actix")]
mod guard_input {
    use super::*;
    use actix_web::http::header::{self, HeaderValue};
    use actix_web::{App, HttpRequest, HttpResponse, test, web};
    use axiam_sdk::middleware::{AxiamUser, resource_from_path};
    use axiam_sdk::token::JwksVerifier;
    use base64::Engine as _;

    async fn whoami(_user: AxiamUser) -> HttpResponse {
        HttpResponse::Ok().finish()
    }

    async fn resource(request: HttpRequest) -> actix_web::Result<HttpResponse> {
        resource_from_path(&request, "id")?;
        Ok(HttpResponse::Ok().finish())
    }

    fn percent(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("%{b:02X}")).collect()
    }

    #[actix_web::test]
    async fn guard_input_vectors() {
        let jwks = MockServer::start().await;
        management_support::mount_jwks(&jwks).await;
        let base = url::Url::parse(&jwks.uri()).unwrap();
        let verifier = JwksVerifier::new(reqwest::Client::new(), &base)
            .unwrap()
            .expect_tenant_id(management_support::TENANT_ID.parse().unwrap())
            .accept_any_tenant_audience()
            .into_guard()
            .expect("the verifier states its audience");
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(verifier))
                .route("/me", web::get().to(whoami))
                .route("/r/{id}", web::get().to(resource)),
        )
        .await;
        for case in cases("guard_input") {
            let name = text(case, "name");
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(text(case, "value_b64"))
                .unwrap();
            let with = |prefix: &str| {
                HeaderValue::from_bytes(&[prefix.as_bytes(), &bytes].concat()).unwrap()
            };
            let request = match text(case, "where") {
                "bearer_token" => test::TestRequest::get()
                    .uri("/me")
                    .insert_header((header::AUTHORIZATION, with("Bearer "))),
                "session_cookie" => test::TestRequest::get()
                    .uri("/me")
                    .insert_header((header::COOKIE, with("axiam_access="))),
                "resource_id" => test::TestRequest::get().uri(&format!("/r/{}", percent(&bytes))),
                other => panic!("unknown place {other}"),
            };
            let response = test::call_service(&app, request.to_request()).await;
            assert_eq!(
                u64::from(response.status().as_u16()),
                case["status"].as_u64().unwrap(),
                "{name}"
            );
            let body: Value = test::read_body_json(response).await;
            assert_eq!(body["error"], case["error"], "{name}");
        }
    }
}

// `mailed_links` (§25.4 rule 4) binds an SDK that ships a helper which parses
// such a link; this one ships none.
