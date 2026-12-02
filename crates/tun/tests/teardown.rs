#![cfg(target_os = "linux")]

mod support;

use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::Tasks;
use concord_common::sync::lock;
use concord_tun::route::Op;
use concord_tun::route::fake::Gate;
use concord_tun::testing::start_gated;
use concord_tun::{
    Congestion, Finished, Prefix, SelfExclusion, StartError, TunDeps, TunOptions, TunRunner,
};
use support::channel_sink;
use tokio::time::timeout;

const NAME: &str = "concord-down";
const RULES: std::ops::RangeInclusive<u32> = 9000..=9010;

#[derive(Default)]
struct Exclusions(Mutex<Vec<&'static str>>);

impl SelfExclusion for Exclusions {
    fn exclude(&self, device: &str) {
        assert_eq!(device, NAME);
        lock(&self.0).push("exclude");
    }

    fn release(&self) {
        lock(&self.0).push("release");
    }
}

fn options() -> TunOptions {
    TunOptions {
        device: Some(NAME.to_owned()),
        auto_route: true,
        inet4_address: vec![Prefix::parse("198.18.0.1/30").unwrap()],
        inet6_address: vec![Prefix::parse("fdfe:dcba:9876::1/126").unwrap()],
        ..TunOptions::default()
    }
}

fn start(gate: Arc<Gate>) -> (concord_tun::Starting, Arc<Exclusions>) {
    start_as(&options(), gate)
}

fn start_as(options: &TunOptions, gate: Arc<Gate>) -> (concord_tun::Starting, Arc<Exclusions>) {
    let (sink, _tcp, _udp) = channel_sink();
    let exclusions = Arc::new(Exclusions::default());
    let deps = TunDeps {
        sink,
        dns: None,
        congestion: Congestion::Cubic,
        exclusion: Some(Arc::clone(&exclusions) as Arc<dyn SelfExclusion>),
        tasks: Tasks::current(Default::default(), Default::default()),
    };
    (start_gated(options, deps, gate), exclusions)
}

fn ip(args: &[&str]) -> (bool, String) {
    let out = Command::new("ip").args(args).output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

fn interface_exists() -> bool {
    ip(&["link", "show", "dev", NAME]).0
}

/// What the host still holds of a generation: rules in Concord's range, routes in its table,
/// the interface.
fn left_over() -> Vec<String> {
    let mut left = Vec::new();
    for family in ["-4", "-6"] {
        for line in ip(&[family, "rule", "show"]).1.lines() {
            let priority = line.split(':').next().and_then(|p| p.trim().parse().ok());
            if priority.is_some_and(|p| RULES.contains(&p)) {
                left.push(format!("rule {line}"));
            }
        }
        for line in ip(&[family, "route", "show", "table", "2022"]).1.lines() {
            left.push(format!("route {line}"));
        }
    }
    if interface_exists() {
        left.push(format!("interface {NAME}"));
    }
    left
}

async fn ended(finished: Finished) {
    timeout(Duration::from_secs(10), finished.wait())
        .await
        .expect("the generation did not end");
}

fn closed_clean(exclusions: &Exclusions, what: &str) {
    assert_eq!(left_over(), Vec::<String>::new(), "{what}");
    assert_eq!(*lock(&exclusions.0), ["exclude", "release"], "{what}");
}

#[tokio::test]
#[ignore = "needs root in a network namespace of its own; creates a TUN interface"]
async fn a_start_cancelled_after_any_step_leaves_nothing() {
    for at in 0.. {
        let gate = Gate::new(Op::Add, at);
        let (starting, exclusions) = start(Arc::clone(&gate));
        let finished = starting.finished();
        let waited = tokio::select! {
            biased;
            () = gate.reached.notified() => None,
            result = starting.wait() => Some(result),
        };
        let last = match waited {
            None => {
                gate.release.notify_one();
                false
            }
            Some(result) => {
                let runner: TunRunner = result.unwrap();
                runner.stop().await;
                true
            }
        };
        ended(finished).await;
        closed_clean(&exclusions, &format!("start cancelled after add {at}"));
        if last {
            assert!(at > 3, "the plan has only {at} steps");
            break;
        }
    }
}

#[tokio::test]
#[ignore = "needs root in a network namespace of its own; creates a TUN interface"]
async fn a_stop_cancelled_at_any_step_still_undoes_everything() {
    for at in 0.. {
        let gate = Gate::new(Op::Delete, at);
        let (starting, exclusions) = start(Arc::clone(&gate));
        let finished = starting.finished();
        let runner = starting.wait().await.unwrap();
        let reached = tokio::select! {
            biased;
            () = gate.reached.notified() => true,
            _ = runner.stop() => false,
        };
        if reached {
            assert!(interface_exists(), "the device closed before delete {at}");
            gate.release.notify_one();
        }
        ended(finished).await;
        closed_clean(&exclusions, &format!("stop cancelled at delete {at}"));
        if !reached {
            assert!(at > 2, "the undo has only {at} steps");
            break;
        }
    }
}

#[tokio::test]
#[ignore = "needs root in a network namespace of its own; creates a TUN interface"]
async fn a_rule_left_in_concords_range_is_swept() {
    let (ok, _) = ip(&[
        "rule",
        "add",
        "priority",
        "9010",
        "from",
        "10.99.0.0/16",
        "lookup",
        "2022",
    ]);
    assert!(ok);
    let (starting, exclusions) = start(Gate::new(Op::Add, usize::MAX));
    let finished = starting.finished();
    let runner = match starting.wait().await {
        Ok(runner) => runner,
        Err(StartError { detail, .. }) => panic!("{detail}"),
    };
    assert!(!ip(&["rule", "show"]).1.contains("10.99.0.0/16"));
    runner.stop().await;
    ended(finished).await;
    closed_clean(&exclusions, "after the sweep");
}

#[tokio::test]
#[ignore = "needs root in a network namespace of its own; creates a TUN interface"]
async fn without_auto_route_a_stale_copy_of_the_rule_is_replaced_and_others_stay() {
    let without = TunOptions {
        auto_route: false,
        iproute2_rule_index: 9100,
        ..options()
    };
    let held = |oif: &str| -> Vec<String> {
        ip(&["-6", "rule", "show"])
            .1
            .lines()
            .filter(|line| line.contains(&format!("oif {oif} ")))
            .filter_map(|line| line.split(':').next().map(|p| p.trim().to_owned()))
            .collect()
    };
    for stale in ["9000", "9100"] {
        for oif in [NAME, "lo"] {
            let (ok, _) = ip(&[
                "-6", "rule", "add", "priority", stale, "oif", oif, "lookup", "2022",
            ]);
            assert!(ok);
        }
        let (starting, exclusions) = start_as(&without, Gate::new(Op::Add, usize::MAX));
        let finished = starting.finished();
        let runner = match starting.wait().await {
            Ok(runner) => runner,
            Err(StartError { detail, .. }) => panic!("{detail}"),
        };
        assert_eq!(
            (held(NAME), held("lo")),
            (vec!["9100".into()], vec![stale.into()]),
            "{stale}"
        );
        runner.stop().await;
        ended(finished).await;
        assert_eq!(
            (held(NAME), held("lo")),
            (vec![], vec![stale.into()]),
            "{stale}"
        );
        let (ok, _) = ip(&[
            "-6", "rule", "del", "priority", stale, "oif", "lo", "lookup", "2022",
        ]);
        assert!(ok);
        closed_clean(
            &exclusions,
            &format!("after a start without auto_route over {stale}"),
        );
    }
}
