//! CONTRACT.md §10.4 rule 2 (contract 1.77): the feed is polled in the background, in one
//! flight, with its own timeout, and a cancelled caller is not a failed fetch.

#![cfg(feature = "rest")]

use std::time::{Duration, Instant};

use axiam_sdk::token::revocation::RevocationFeed;
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SID: &str = "44444444-4444-4444-8444-444444444444";

async fn server(delay: Duration, ttl: u64) -> (MockServer, RevocationFeed) {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/oauth2/revocations"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"alg": "SHA-256", "ttl": ttl,
                                      "revoked": [RevocationFeed::entry_for(SID)]}))
                .set_delay(delay),
        )
        .mount(&server)
        .await;
    let base = url::Url::parse(&server.uri()).unwrap();
    let feed = RevocationFeed::new(reqwest::Client::new(), &base).unwrap();
    (server, feed)
}

async fn fetches(server: &MockServer) -> usize {
    server.received_requests().await.unwrap().len()
}

fn guards(feed: &RevocationFeed) -> Vec<tokio::task::JoinHandle<bool>> {
    (0..20)
        .map(|_| {
            let feed = feed.clone();
            tokio::spawn(async move { feed.is_revoked(SID).await })
        })
        .collect()
}

#[tokio::test]
async fn twenty_guards_before_the_first_answer_share_one_request() {
    let (server, feed) = server(Duration::from_millis(300), 900).await;
    let started = Instant::now();
    for guard in guards(&feed) {
        assert!(guard.await.unwrap());
    }
    assert_eq!(fetches(&server).await, 1);
    assert!(started.elapsed() < Duration::from_millis(1500));
}

#[tokio::test]
async fn a_cancelled_first_caller_does_not_stop_the_fetch() {
    let (server, feed) = server(Duration::from_millis(300), 900).await;
    let first = {
        let feed = feed.clone();
        tokio::spawn(async move { feed.is_revoked(SID).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    let others = guards(&feed);
    first.abort();
    for guard in others {
        assert!(guard.await.unwrap());
    }
    assert_eq!(fetches(&server).await, 1);
}

#[tokio::test]
async fn a_feed_that_never_answers_holds_no_guard_past_its_timeout() {
    let (server, feed) = server(Duration::from_secs(60), 900).await;
    let started = Instant::now();
    for guard in guards(&feed) {
        assert!(!guard.await.unwrap());
    }
    assert!(
        started.elapsed() < Duration::from_secs(9),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(fetches(&server).await, 1);
}

#[tokio::test]
async fn the_held_set_is_gone_after_its_ttl() {
    let (server, feed) = server(Duration::ZERO, 1).await;
    feed.refresh().await;
    assert!(feed.is_revoked(SID).await);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(!feed.is_revoked(SID).await);
    assert_eq!(fetches(&server).await, 1, "the interval has not passed");
}
