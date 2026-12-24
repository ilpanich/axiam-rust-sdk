//! Contract 1.75, CONTRACT.md §10.1 rules 6 and 14: a guard states its
//! audience, and a UMA permission token is refused unless asked for.

#![cfg(feature = "rest")]

mod guard_support;

use axiam_sdk::AxiamError;
use axiam_sdk::token::{JwksVerifier, PresentedProofs};
use guard_support::*;
use serde_json::{Value, json};

const RESOURCE: &str = "9a1f0c52-0000-4000-8000-0000000000b2";

#[tokio::test]
async fn a_verifier_with_neither_audience_option_refuses_a_valid_token() {
    let key = Key::generate();
    let (_server, verifier) = verifier(vec![key.jwk()]).await;
    let result = verifier.verify(&key.sign(&claims())).await;
    assert!(result.is_err(), "accepted with no audience configured");
}

#[tokio::test]
async fn a_permission_token_is_refused_by_default() {
    let key = Key::generate();
    let (_server, verifier) = verifier(vec![key.jwk()]).await;
    let verifier = verifier.expect_audience("axiam:user");
    let rpt = with(claims(), "permissions", json!([]));
    assert!(
        verifier.verify(&key.sign(&rpt)).await.is_err(),
        "RPT accepted as a sign-in"
    );
}

/// A verifier over a fresh key, configured by `configure`.
async fn configured(
    configure: impl FnOnce(JwksVerifier) -> JwksVerifier,
) -> (wiremock::MockServer, Key, JwksVerifier) {
    let key = Key::generate();
    let (server, verifier) = verifier(vec![key.jwk()]).await;
    (server, key, configure(verifier))
}

fn refusal(verifier: JwksVerifier) -> String {
    let Err(error) = verifier.into_guard() else {
        panic!("the guard started");
    };
    assert!(
        matches!(error, AxiamError::Network { .. }),
        "not the client-side validation error: {error}"
    );
    error.to_string()
}

#[tokio::test]
async fn a_guard_without_an_audience_or_the_opt_out_does_not_start() {
    let unconfigured: [fn(JwksVerifier) -> JwksVerifier; 5] = [
        |v| v,
        |v| v.expect_audience(""),
        |v| v.expect_audiences(Vec::<String>::new()),
        |v| v.expect_audiences([""]),
        |v| v.expect_audiences(["axiam:user", " "]),
    ];
    for configure in unconfigured {
        let (_server, _key, verifier) = configured(configure).await;
        let message = refusal(verifier);
        for name in [
            "configuration error",
            "expect_audience",
            "accept_any_tenant_audience",
        ] {
            assert!(message.contains(name), "{message}");
        }
        assert!(message.contains("axiam:user") && message.contains("axiam:m2m"));
    }
}

#[tokio::test]
async fn contradictory_audience_options_do_not_start() {
    let (_server, _key, both) =
        configured(|v| v.expect_audience("a").accept_any_tenant_audience()).await;
    refusal(both);
    let (_server, _key, differing) =
        configured(|v| v.expect_audience("a").expect_audiences(["b"])).await;
    refusal(differing);
    let (_server, _key, same) =
        configured(|v| v.expect_audience("a").expect_audiences(["a", "a"])).await;
    assert!(same.into_guard().is_ok());
}

#[tokio::test]
async fn any_of_the_expected_audiences_is_admitted() {
    let (_server, key, verifier) = configured(|v| v.expect_audiences(["a", "b"])).await;
    let guard = verifier.into_guard().unwrap();
    for (aud, admitted) in [(json!("a"), true), (json!("b"), true), (json!("c"), false)] {
        let token = key.sign(&with(claims(), "aud", aud.clone()));
        assert_eq!(guard.verify(&token).await.is_ok(), admitted, "aud {aud}");
    }
}

#[tokio::test]
async fn the_opt_out_relaxes_the_audience_only() {
    let (_server, key, verifier) = configured(JwksVerifier::accept_any_tenant_audience).await;
    let guard = verifier.into_guard().unwrap();
    for aud in ["axiam:user", "axiam:m2m", "https://api.example.com"] {
        let token = key.sign(&with(claims(), "aud", json!(aud)));
        guard.verify(&token).await.expect("any audience");
    }
    let other_tenant = with(claims(), "tenant_id", json!(uuid::Uuid::new_v4()));
    assert!(guard.verify(&key.sign(&other_tenant)).await.is_err());
    let expired = with(claims(), "exp", json!(now() - 3600));
    assert!(guard.verify(&key.sign(&expired)).await.is_err());
    let header = json!({"alg": "EdDSA", "typ": "JWT", "kid": KID});
    let wrong_typ = key.sign_with_header(&header, &claims());
    assert!(guard.verify(&wrong_typ).await.is_err());
}

#[tokio::test]
async fn an_unconfigured_verify_call_reports_the_configuration_error() {
    let (server, key, verifier) = configured(|v| v).await;
    let token = key.sign(&claims());
    for result in [
        verifier.verify(&token).await,
        verifier.verify_sender_constrained(&token, None).await,
        verifier
            .verify_with_proofs(&token, PresentedProofs::default())
            .await,
    ] {
        let error = result.unwrap_err();
        assert!(matches!(error, AxiamError::Network { .. }), "{error}");
        assert!(error.to_string().contains("expect_audience"), "{error}");
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// The five shapes of a `permissions` member: the first two well-formed.
fn permission_claims() -> [Value; 5] {
    let entry = json!({"resource_id": RESOURCE, "resource_scopes": ["read"], "exp": now() + 300});
    [
        json!([entry]),
        json!([]),
        json!(null),
        json!("read"),
        json!([["not", "an", "object"]]),
    ]
}

#[tokio::test]
async fn a_permission_token_needs_the_opt_in_and_a_well_formed_claim() {
    let defaults: [fn(JwksVerifier) -> JwksVerifier; 2] = [
        |v| v.expect_audience("axiam:user"),
        JwksVerifier::accept_any_tenant_audience,
    ];
    for configure in defaults {
        let (_server, key, verifier) = configured(configure).await;
        for claim in permission_claims() {
            let token = key.sign(&with(claims(), "permissions", claim.clone()));
            assert!(verifier.verify(&token).await.is_err(), "{claim}");
        }
    }

    let (_server, key, verifier) =
        configured(|v| v.expect_audience("axiam:user").accept_permission_tokens()).await;
    for (index, claim) in permission_claims().into_iter().enumerate() {
        let token = key.sign(&with(claims(), "permissions", claim.clone()));
        let result = verifier.verify(&token).await;
        match index {
            0 => assert_eq!(result.unwrap().permissions.unwrap().len(), 1),
            1 => assert!(result.unwrap().permissions.unwrap().is_empty()),
            _ => assert!(result.is_err(), "{claim}"),
        }
    }
    let ordinary = verifier.verify(&key.sign(&claims())).await.unwrap();
    assert!(ordinary.permissions.is_none());

    let elsewhere = with(with(claims(), "permissions", json!([])), "aud", json!("x"));
    assert!(verifier.verify(&key.sign(&elsewhere)).await.is_err());

    // An entry past its own `exp` (beyond the leeway) counts as absent.
    let stale = json!([{"resource_id": RESOURCE, "resource_scopes": ["read"], "exp": now() - 120}]);
    let token = key.sign(&with(claims(), "permissions", stale));
    let permissions = verifier.verify(&token).await.unwrap().permissions;
    assert!(permissions.unwrap().is_empty());
}

#[cfg(feature = "actix")]
mod actix {
    use super::*;
    use actix_web::{App, HttpResponse, test, web};
    use axiam_sdk::client::AxiamClient;
    use axiam_sdk::middleware::{
        AxiamUser, RequireAccess, require_role_check, require_scope_check,
    };
    use axiam_sdk::token::GuardVerifier;
    use uuid::Uuid;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn status(app_data: impl FnOnce(&mut web::ServiceConfig), token: &str) -> u16 {
        let app = test::init_service(App::new().configure(app_data).route(
            "/",
            web::get().to(|_: AxiamUser| async { HttpResponse::Ok().finish() }),
        ))
        .await;
        let request = test::TestRequest::get()
            .uri("/")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        test::call_service(&app, request).await.status().as_u16()
    }

    #[actix_web::test]
    async fn the_extractor_reads_only_a_guard_verifier() {
        let (_server, key, verifier) = configured(|v| v.expect_audience("axiam:user")).await;
        let plain = web::Data::new(verifier);
        let token = key.sign(&claims());
        let code = status(
            |config| {
                config.app_data(plain);
            },
            &token,
        )
        .await;
        assert_eq!(code, 500);
    }

    /// The identity the extractor builds for `token`.
    async fn extract(guard: GuardVerifier, token: &str) -> Result<AxiamUser, u16> {
        use actix_web::FromRequest as _;
        let request = test::TestRequest::get()
            .app_data(web::Data::new(guard))
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_http_request();
        AxiamUser::from_request(&request, &mut actix_web::dev::Payload::None)
            .await
            .map_err(|e| actix_web::ResponseError::status_code(&e).as_u16())
    }

    #[actix_web::test]
    async fn require_access_confines_a_permission_token_to_its_pairs() {
        let (_server, key, verifier) =
            configured(|v| v.expect_audience("axiam:user").accept_permission_tokens()).await;
        let guard = verifier.into_guard().unwrap();
        let [listed, ..] = permission_claims();
        let claims = with(
            with(claims(), "roles", json!(["admin"])),
            "scope",
            json!("admin"),
        );
        let token = key.sign(&with(claims, "permissions", listed));
        let user = extract(guard, &token).await.expect("require_auth admits");

        assert!(require_role_check(&user, &["admin"]).is_err());
        assert!(require_scope_check(&user, &["admin"]).is_err());

        let server = MockServer::start().await;
        let client = AxiamClient::builder()
            .base_url(server.uri())
            .unwrap()
            .tenant_slug("acme")
            .build()
            .unwrap();
        let resource = Uuid::parse_str(RESOURCE).unwrap();
        for (action, id) in [("write", resource), ("read", Uuid::new_v4())] {
            let denied = RequireAccess::new(action).check(&client, &user, id).await;
            assert_eq!(
                actix_web::ResponseError::status_code(&denied.unwrap_err()).as_u16(),
                403
            );
        }
        assert!(server.received_requests().await.unwrap().is_empty());

        for allowed in [true, false] {
            server.reset().await;
            Mock::given(method("POST"))
                .and(path("/api/v1/authz/check"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({ "allowed": allowed })),
                )
                .expect(1)
                .mount(&server)
                .await;
            let decision = RequireAccess::new("read")
                .check(&client, &user, resource)
                .await;
            assert_eq!(decision.is_ok(), allowed);
        }
    }
}

/// §28.5 rule 3: a guard that announces a resource identifier expects exactly
/// that one audience, so it does not start with several.
#[cfg(feature = "actix")]
#[tokio::test]
async fn a_metadata_url_with_several_audiences_does_not_start() {
    const URL: &str = "https://rs.example.com/.well-known/oauth-protected-resource";
    let resource = "https://rs.example.com/mcp";
    let (_server, _key, several) = configured(|v| {
        v.expect_audiences([resource, "axiam:user"])
            .with_resource_metadata_url(URL)
            .unwrap()
    })
    .await;
    assert!(refusal(several).contains("exactly one"));

    // Added after the URL, too.
    let (_server, _key, later) = configured(|v| {
        v.expect_audiences([resource])
            .with_resource_metadata_url(URL)
            .unwrap()
            .expect_audiences([resource, "axiam:user"])
    })
    .await;
    refusal(later);

    // One distinct audience, however often it is named.
    let (_server, _key, repeated) = configured(|v| {
        v.expect_audiences([resource, resource])
            .with_resource_metadata_url(URL)
            .unwrap()
    })
    .await;
    assert!(repeated.into_guard().is_ok());
}

/// A permission entry names its resource as 8-4-4-4-12, and no other way.
#[tokio::test]
async fn a_permission_entry_takes_only_the_hyphenated_uuid_form() {
    let (_server, key, verifier) =
        configured(|v| v.expect_audience("axiam:user").accept_permission_tokens()).await;
    let simple = RESOURCE.replace('-', "");
    for (form, admitted) in [
        (RESOURCE.to_string(), true),
        (RESOURCE.to_uppercase(), true),
        (simple.clone(), false),
        (format!("{{{RESOURCE}}}"), false),
        (format!("urn:uuid:{RESOURCE}"), false),
    ] {
        let entry = json!([{"resource_id": form, "resource_scopes": ["read"], "exp": now() + 300}]);
        let token = key.sign(&with(claims(), "permissions", entry));
        assert_eq!(verifier.verify(&token).await.is_ok(), admitted, "{form}");
    }
}
