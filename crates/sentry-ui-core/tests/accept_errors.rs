//! The server when accept() fails for want of file descriptors. Alone in
//! its test binary: it takes every descriptor the process may open.

use hyper_util::rt::TokioIo;
use sentry_proto::protocol as pb;
use sentry_proto::protocol::ui_client::UiClient;
use sentry_ui_core::{Core, Settings};
use std::time::Duration;
use tonic::transport::{Endpoint, Uri};

fn open_descriptors() -> u64 {
    std::fs::read_dir("/proc/self/fd").unwrap().count() as u64
}

/// Out of descriptors, accept() fails (EMFILE) with the connection still
/// queued. The server waits and goes on accepting: it used to stop
/// listening for good, without a word.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_survives_running_out_of_descriptors() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("sentry-ui.sock");
    let mut settings = Settings::default();
    settings.server.address = format!("unix://{}", sock.display());
    let core = Core::new(settings, dir.path().join("s.json"), tokio::runtime::Handle::current()).unwrap();
    let mut bus = core.bus.subscribe();
    core.start();
    for _ in 0..100 {
        if core.server_state().listening {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(core.server_state().listening);

    // Every descriptor but one is taken...
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid rlimit to fill in.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, 0);
    let saved = limit;
    limit.rlim_cur = (open_descriptors() + 64).min(limit.rlim_max);
    // SAFETY: `limit` is a valid rlimit, within the hard limit.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
    let mut fillers = Vec::new();
    loop {
        // SAFETY: duplicates the standard input; the copies are only closed.
        let fd = unsafe { libc::dup(0) };
        if fd < 0 {
            break;
        }
        fillers.push(fd);
    }
    // SAFETY: a descriptor opened above, closed once.
    unsafe { libc::close(fillers.pop().unwrap()) };
    // ... and a daemon connects with the last: accept() has none.
    let waiting = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    for fd in fillers {
        // SAFETY: descriptors opened above, each closed once.
        unsafe { libc::close(fd) };
    }
    // SAFETY: the limit read above.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &saved) }, 0);

    // The server still listens, and daemons connect.
    let path = sock.clone();
    let channel = Endpoint::from_static("http://[::]:50051")
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let path = path.clone();
            async move { Ok::<_, std::io::Error>(TokioIo::new(tokio::net::UnixStream::connect(path).await?)) }
        }))
        .await
        .unwrap();
    let reply = tokio::time::timeout(
        Duration::from_secs(10),
        UiClient::new(channel).subscribe(pb::ClientConfig {
            name: "host".into(),
            ..Default::default()
        }),
    )
    .await;
    assert!(reply.expect("an answer from the server").is_ok());
    let state = core.server_state();
    assert!(state.listening && state.error.is_empty(), "{state:?}");
    assert!(core.nodes.get(sentry_ui_core::nodes::LOCAL_ADDR).is_some());
    while let Ok(ev) = bus.try_recv() {
        assert_ne!(ev.topic, "server-error", "{}", ev.payload);
    }
    drop(waiting);
    core.stop();
}
