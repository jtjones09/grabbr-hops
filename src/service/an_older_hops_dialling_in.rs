//! A machine running a hops older than v0.13.1 offers only classical key
//! exchange, and this one refuses it (#18). When it dials in, the person
//! here is told which device to update, by name.
//!
//! The whole daemon in this process; the older machine is a client offering
//! only the groups the `ring` provider offered, dialling the daemon's real
//! listener. What is observed is what the app is told over the IPC socket.

use super::in_process::{DEADLINE, Daemon};
use crate::test_harness::{classical_only_client, machine, run_local};
use crate::trust::Caps;
use hops_ipc::FrontendEvent;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

// LEDGER T18-5 | class B | 5 runtime log line: the app's Error event over the real IPC socket, after a classical-only client dials the daemon's production listener
/// An older hops dialling in at a device's address is refused, and the app
/// is told to update hops on that device, by the name it was paired under.
#[test]
fn an_older_hops_dialling_in_is_named_to_the_app() {
    run_local(async {
        let desk = machine();
        let daemon = Daemon::start_paired(
            "oldin",
            &format!(
                "[[clients]]\nposition = \"left\"\nips = [\"127.0.0.1\"]\nport = 9\n\
                 fingerprint = \"{fp}\"\n",
                fp = desk.fingerprint
            ),
            &[(&desk.fingerprint, "desk mac", Caps::INBOUND)],
            input_capture::Backend::Dummy,
            input_emulation::Backend::Dummy,
        )
        .await;
        let (port, ipc) = (daemon.port(), daemon.ipc());
        let told = daemon
            .run_while(async move {
                let mut app = ipc.connect().await;
                let ep = quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr"))
                    .expect("endpoint");
                let at: SocketAddr = (Ipv4Addr::LOCALHOST, port).into();
                let deadline = tokio::time::Instant::now() + DEADLINE;
                loop {
                    let cfg = classical_only_client(&desk, crate::transport::ALPN);
                    let dialled = tokio::time::timeout(
                        Duration::from_secs(2),
                        ep.connect_with(cfg, at, "grabbr").expect("connect"),
                    )
                    .await;
                    assert!(
                        !matches!(dialled, Ok(Ok(_))),
                        "the daemon completed a handshake offering only classical key \
                         exchange"
                    );
                    let told = app.exchange(&[]).await.into_iter().find_map(|e| match e {
                        FrontendEvent::Error(text) if text.contains("older than") => Some(text),
                        _ => None,
                    });
                    if let Some(told) = told {
                        return told;
                    }
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "the app was never told an older hops dialled in"
                    );
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await;
        assert_eq!(told, super::without_hybrid_notice("desk mac"));
    });
}
