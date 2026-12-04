#![cfg(feature = "script")]

use std::io;
use std::sync::Arc;

use arc_swap::ArcSwap;
use concord_common::{BoxStream, Tasks};
use concord_mitm::{
    QuickJs, ScriptDial, ScriptInvocation, ScriptResponse, ScriptRuntime, default_limits,
};
use concord_platform::HomeDir;
use concord_tls::TrustStore;

struct NoDial;

#[async_trait::async_trait]
impl ScriptDial for NoDial {
    async fn dial(&self, _host: &str, _port: u16) -> io::Result<BoxStream> {
        Err(io::Error::other("no network"))
    }

    fn tasks(&self) -> Tasks {
        Tasks::current(Default::default(), Default::default())
    }
}

fn invocation(body: usize) -> ScriptInvocation {
    let mut invocation = ScriptInvocation::base(Arc::new(NoDial));
    invocation.response = Some(ScriptResponse {
        status: 200,
        header: Default::default(),
        body: Some(vec![b'a'; body].into()),
        trailers: None,
    });
    invocation
}

#[tokio::test]
async fn a_public_run_takes_a_body_within_the_runtimes_budget_only() {
    let home = tempfile::tempdir().unwrap();
    let trust = Arc::new(ArcSwap::new(TrustStore::new(&[], Vec::new())));
    let runtime = QuickJs::new(Arc::new(HomeDir::new(home.path())), trust);
    let program = runtime.compile("t", b"$done({})").unwrap();
    program.run(invocation(3000)).await.unwrap();
    let budget = default_limits(cfg!(target_os = "android")).body_buffer as usize;
    assert!(program.run(invocation(budget + 1)).await.is_err());
}
