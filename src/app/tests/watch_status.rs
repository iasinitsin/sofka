use super::*;

#[tokio::test]
async fn watch_error_stays_until_recovery_and_keeps_diagnostics() {
    let (mut app, _rx) = test_app();
    type_resource_query(&mut app, "pods");
    let generation = app.generation;
    app.handle_msg(Msg::WatchError {
        generation,
        error: "connection closed".into(),
        failure: WatchFailure::Response,
    });
    assert_eq!(app.flash, "watch failed; retrying: connection closed");
    app.flash_since = Instant::now() - Duration::from_secs(30);
    app.expire_flash();
    assert!(app.flash_err);
    app.handle_msg(Msg::Reset { generation });
    app.handle_msg(Msg::Synced { generation });
    assert!(app.flash_err, "a list does not prove that the watch works");
    app.handle_msg(Msg::WatchRecovered {
        generation: generation - 1,
    });
    assert!(app.flash_err);
    app.handle_msg(Msg::WatchRecovered { generation });
    assert!(app.flash.is_empty());
    assert!(!app.flash_err);
    assert_eq!(app.watch_errors, 1);
    assert_eq!(app.last_error.as_deref(), Some("connection closed"));
}

#[tokio::test]
async fn watch_recovery_preserves_a_later_error_and_pending_action() {
    let (mut app, _rx) = test_app();
    type_resource_query(&mut app, "pods");
    let generation = app.generation;
    let claim = app.claim_status("deleting api…");
    app.handle_msg(Msg::WatchError {
        generation,
        error: "connection closed".into(),
        failure: WatchFailure::Response,
    });
    app.handle_msg(Msg::WatchRecovered { generation });
    app.handle_msg(Msg::Flash {
        generation,
        claim,
        message: "delete failed: forbidden".into(),
        err: true,
    });
    assert_eq!(app.flash, "delete failed: forbidden");
    app.handle_msg(Msg::WatchRecovered { generation });
    assert_eq!(app.flash, "delete failed: forbidden");
    assert!(app.flash_err);

    app.handle_msg(Msg::WatchError {
        generation,
        error: "connection closed".into(),
        failure: WatchFailure::Response,
    });
    app.handle_msg(Msg::Error {
        generation,
        error: "another failure".into(),
    });
    app.handle_msg(Msg::WatchRecovered { generation });
    assert_eq!(app.flash, "error: another failure");
    assert!(app.flash_err);
}

#[tokio::test]
async fn changing_resources_clears_only_the_old_watch_error() {
    let (mut app, _rx) = test_app();
    type_resource_query(&mut app, "pods");
    let generation = app.generation;
    app.handle_msg(Msg::WatchError {
        generation,
        error: "connection closed".into(),
        failure: WatchFailure::Response,
    });
    app.handle_key(press(KeyCode::Char('r'))).unwrap();
    assert!(!app.flash.contains("connection closed"));
    app.handle_msg(Msg::WatchError {
        generation,
        error: "old failure".into(),
        failure: WatchFailure::Response,
    });
    assert!(!app.flash.contains("old failure"));
}

#[tokio::test]
async fn watch_status_recovers_after_a_start_failure() {
    let (client, attempts) = scripted_watch_client(|attempt| match attempt {
        0 => Answer::Refuse,
        _ => Answer::Open { bookmark: true },
    });
    let (mut app, mut rx) = test_app();
    app.cluster.client = client;
    type_resource_query(&mut app, "pods");
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut failed = false;
        loop {
            let msg = rx.recv().await.unwrap();
            let recovered = matches!(msg, Msg::WatchRecovered { .. });
            if matches!(msg, Msg::WatchError { .. }) {
                failed = true;
            }
            app.handle_msg(msg);
            if recovered && failed {
                break;
            }
        }
    })
    .await
    .expect("watch did not recover");
    assert!(app.flash.is_empty(), "{}", app.flash);
    assert!(!app.flash_err);
    assert_eq!(app.watch_errors, 1);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    app.handle_key(press(KeyCode::Char('q'))).unwrap();
}

/// How the scripted API server answers one pods watch request.
enum Answer {
    /// The connection fails before any response.
    Refuse,
    /// The stream stays open, after the streaming list's end bookmark.
    Open { bookmark: bool },
    /// The connection drops mid-stream, after the end bookmark.
    Cut { bookmark: bool },
    /// After the end bookmark, the server reports the resource version
    /// expired, which makes the watcher list again.
    Expire,
}

/// A pods watch whose `n`th request (from 0) is answered per `script`.
fn scripted_watch_client(
    script: fn(usize) -> Answer,
) -> (kube::Client, Arc<std::sync::atomic::AtomicUsize>) {
    use futures_util::stream;
    use hyper::body::{Bytes, Frame};
    use std::sync::atomic::AtomicUsize;

    let attempts = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&attempts);
    let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
        let watch = request.uri().path().ends_with("/pods")
            && request
                .uri()
                .query()
                .is_some_and(|q| q.contains("watch=true"));
        let attempt = watch.then(|| seen.fetch_add(1, Ordering::SeqCst));
        async move {
            let Some(attempt) = attempt else {
                let body = stream::iter([Ok::<_, std::io::Error>(Frame::data(
                    Bytes::from_static(b"{}"),
                ))]);
                return Ok::<_, kube::Error>(http::Response::new(http_body_util::StreamBody::new(
                    body.boxed(),
                )));
            };
            let (bookmark, cut) = match script(attempt) {
                Answer::Refuse => {
                    let refused = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
                    return Err(kube::Error::Service(refused.into()));
                }
                Answer::Open { bookmark } => (bookmark, false),
                Answer::Cut { bookmark } => (bookmark, true),
                Answer::Expire => {
                    let frames = stream::iter([Ok::<_, std::io::Error>(Frame::data(
                        Bytes::from_static(
                            concat!(
                                "{\"type\":\"BOOKMARK\",\"object\":{\"apiVersion\":\"v1\",\"kind\":\"Pod\",",
                                "\"metadata\":{\"resourceVersion\":\"10\",\"annotations\":",
                                "{\"k8s.io/initial-events-end\":\"true\"}}}}\n",
                                "{\"type\":\"ERROR\",\"object\":{\"apiVersion\":\"v1\",\"kind\":\"Status\",",
                                "\"status\":\"Failure\",\"message\":\"too old resource version\",",
                                "\"reason\":\"Expired\",\"code\":410}}\n"
                            )
                            .as_bytes(),
                        ),
                    ))]);
                    return Ok(http::Response::new(http_body_util::StreamBody::new(
                        frames.chain(stream::pending()).boxed(),
                    )));
                }
            };
            let mut frames = Vec::new();
            if bookmark {
                frames.push(Ok(Frame::data(Bytes::from_static(
                    concat!(
                        "{\"type\":\"BOOKMARK\",\"object\":{\"apiVersion\":\"v1\",\"kind\":\"Pod\",",
                        "\"metadata\":{\"resourceVersion\":\"10\",\"annotations\":",
                        "{\"k8s.io/initial-events-end\":\"true\"}}}}\n"
                    )
                    .as_bytes(),
                ))));
            }
            let frames = if cut {
                frames.push(Err(std::io::Error::from(
                    std::io::ErrorKind::ConnectionReset,
                )));
                stream::iter(frames).boxed()
            } else {
                stream::iter(frames).chain(stream::pending()).boxed()
            };
            Ok(http::Response::new(http_body_util::StreamBody::new(frames)))
        }
    });
    (kube::Client::new(service, "default"), attempts)
}

/// A proxy that caps request duration cuts a synced watch mid-stream. The
/// watch resumes from its resource version, so nothing is missing and there
/// is nothing to report beyond the reconnect count.
#[tokio::test]
async fn a_synced_watch_cut_mid_stream_reconnects_without_an_error() {
    let (client, attempts) = scripted_watch_client(|attempt| match attempt {
        0 => Answer::Cut { bookmark: true },
        _ => Answer::Open { bookmark: false },
    });
    let (mut app, mut rx) = test_app();
    app.cluster.client = client;
    type_resource_query(&mut app, "pods");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let msg = rx.recv().await.unwrap();
            assert!(
                !matches!(msg, Msg::WatchError { .. }),
                "unexpected watch error"
            );
            app.handle_msg(msg);
            if app.watch_reconnects == 1 && attempts.load(Ordering::SeqCst) == 2 {
                break;
            }
        }
    })
    .await
    .expect("watch did not reconnect");
    assert!(!app.flash.contains("watch failed"), "{}", app.flash);
    assert!(!app.flash_err);
    assert_eq!(app.watch_errors, 0);
    assert!(app.store.synced);
    app.handle_key(press(KeyCode::Char('q'))).unwrap();
}

/// A connection that drops again right after reconnecting is a real problem,
/// not a request-duration cap, and stays visible.
#[tokio::test]
async fn a_watch_cut_again_right_after_reconnecting_reports_the_error() {
    let (client, _attempts) = scripted_watch_client(|attempt| match attempt {
        0 => Answer::Cut { bookmark: true },
        1 => Answer::Cut { bookmark: false },
        _ => Answer::Open { bookmark: false },
    });
    let (mut app, mut rx) = test_app();
    app.cluster.client = client;
    type_resource_query(&mut app, "pods");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let msg = rx.recv().await.unwrap();
            let failed = matches!(msg, Msg::WatchError { .. });
            app.handle_msg(msg);
            if failed {
                break;
            }
        }
    })
    .await
    .expect("the repeated cut was not reported");
    assert!(
        app.flash.starts_with("watch failed; retrying: "),
        "{}",
        app.flash
    );
    assert!(
        app.flash.contains("Error reading events stream"),
        "{}",
        app.flash
    );
    assert_eq!(app.watch_reconnects, 1);
    assert_eq!(app.watch_errors, 1);
    app.handle_key(press(KeyCode::Char('q'))).unwrap();
}

/// A reconnect counts only once the resumed watch starts. A cut whose next
/// request fails is reported as an error, not counted as a reconnect.
#[tokio::test]
async fn a_cut_watch_that_fails_to_restart_is_not_counted_as_a_reconnect() {
    let (client, _attempts) = scripted_watch_client(|attempt| match attempt {
        0 => Answer::Cut { bookmark: true },
        1 => Answer::Refuse,
        _ => Answer::Open { bookmark: false },
    });
    let (mut app, mut rx) = test_app();
    app.cluster.client = client;
    type_resource_query(&mut app, "pods");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let msg = rx.recv().await.unwrap();
            let failed = matches!(msg, Msg::WatchError { .. });
            app.handle_msg(msg);
            if failed {
                break;
            }
        }
    })
    .await
    .expect("the failed restart was not reported");
    assert_eq!(app.watch_reconnects, 0);
    assert_eq!(app.watch_errors, 1);
    app.handle_key(press(KeyCode::Char('q'))).unwrap();
}

/// A cut before the first list finishes leaves the view without its rows,
/// so it is reported rather than treated as a routine reconnect.
#[tokio::test]
async fn a_watch_cut_before_the_first_sync_reports_the_error() {
    let (client, _attempts) = scripted_watch_client(|attempt| match attempt {
        0 => Answer::Cut { bookmark: false },
        _ => Answer::Open { bookmark: true },
    });
    let (mut app, mut rx) = test_app();
    app.cluster.client = client;
    type_resource_query(&mut app, "pods");
    expect_watch_error(&mut app, &mut rx).await;
    assert_eq!(app.watch_reconnects, 0);
    assert_eq!(app.watch_errors, 1);
    app.handle_key(press(KeyCode::Char('q'))).unwrap();
}

/// After a synced watch expires, the watcher lists again. A cut during that
/// re-list leaves the replacement rows incomplete, so it is reported too.
#[tokio::test]
async fn a_watch_cut_during_a_relist_reports_the_error() {
    let (client, _attempts) = scripted_watch_client(|attempt| match attempt {
        0 => Answer::Expire,
        1 => Answer::Cut { bookmark: false },
        _ => Answer::Open { bookmark: true },
    });
    let (mut app, mut rx) = test_app();
    app.cluster.client = client;
    type_resource_query(&mut app, "pods");
    expect_watch_error(&mut app, &mut rx).await;
    assert_eq!(app.watch_errors, 1);
    app.handle_key(press(KeyCode::Char('q'))).unwrap();
}

/// Feed watch messages to `app` until one reports an error, and check that
/// it is the body-read failure.
async fn expect_watch_error(app: &mut App, rx: &mut Receiver<Msg>) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let msg = rx.recv().await.unwrap();
            assert!(
                !matches!(msg, Msg::WatchReconnected { .. }),
                "a cut during a list was treated as a routine reconnect"
            );
            let failed = matches!(msg, Msg::WatchError { .. });
            app.handle_msg(msg);
            if failed {
                break;
            }
        }
    })
    .await
    .expect("the cut was not reported");
    assert!(
        app.flash.contains("Error reading events stream"),
        "{}",
        app.flash
    );
}

/// RBAC that grants `list` but not `watch` on pods: the view fills from a
/// list, follows the next poll's adds, changes, and deletes, and says in the
/// header that it is polling instead of flashing the refused watch.
#[tokio::test]
async fn a_forbidden_watch_polls_the_view_and_says_so() {
    let (url, seen) = mock_pods_api().await;
    let (mut app, mut rx) = test_app();
    app.cluster.client = mock_cluster(&url).await.client;
    type_resource_query(&mut app, "pods");
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut listed_a = false;
        while !(listed_a
            && app.store.synced
            && app.store.len() == 2
            && app.store.get("default/d").is_some())
        {
            app.handle_msg(rx.recv().await.unwrap());
            listed_a |= app.store.get("default/a").is_some();
        }
    })
    .await
    .expect("the poll did not pick up the changed list");
    assert_eq!(
        app.store
            .get("default/c")
            .unwrap()
            .metadata
            .resource_version
            .as_deref(),
        Some("4")
    );
    assert!(app.watch_polling);
    assert!(!app.flash.contains("watch failed"), "{}", app.flash);
    assert!(!app.flash_err);
    assert_eq!(app.watch_errors, 0);
    let screen = screen_text(&mut app, 140, 30);
    assert!(screen.contains("polling 2s (watch forbidden)"), "{screen}");
    assert!(screen.contains("● polling"), "{screen}");
    app.cluster.context = "a-very-long-context-name-that-fills-a-narrow-header".into();
    app.handle_key(ctrl(KeyCode::Char('e'))).unwrap();
    assert!(app.compact);
    let screen = screen_text(&mut app, 70, 30);
    let header = screen.lines().next().unwrap();
    assert!(header.contains("polling 2s (watch forbidden)"), "{header}");
    app.handle_key(ctrl(KeyCode::Char('e'))).unwrap();

    type_resource_query(&mut app, "services");
    assert_eq!(app.kind_plural, "services");
    assert!(!app.watch_polling);
    let screen = screen_text(&mut app, 140, 30);
    assert!(!screen.contains("polling 2s"), "{screen}");
    let pod_lists = || {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|p| p.contains("/pods") && !p.contains("watch=true"))
            .count()
    };
    let before = pod_lists();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(pod_lists(), before, "the pods poll outlived its view");
}
