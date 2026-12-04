mod bytecode;
mod fetch;
mod run;
mod store;

use std::sync::{Arc, Condvar, Mutex};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use concord_common::sync::lock;
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use rquickjs::{CatchResultExt, Context, Runtime};

use crate::body_pool::BodyPool;
use crate::limits::{Limits, LimitsProfile, script_slot_bytes};
use crate::script::{
    CompileError, ScriptBatch, ScriptError, ScriptInvocation, ScriptProgram, ScriptResult,
    ScriptRuntime,
};
use store::Store;

/// Serializes config-time QuickJS syntax checks outside the live execution `ScriptPool` so at
/// most one compile runtime (capped to the candidate single-slot memory limit) exists at a time.
#[derive(Default)]
struct CompileGate {
    busy: Mutex<bool>,
    cv: Condvar,
}

struct CompileGuard(Arc<CompileGate>);

impl CompileGate {
    fn acquire(self: &Arc<Self>) -> CompileGuard {
        let mut busy = lock(&self.busy);
        while *busy {
            busy = self.cv.wait(busy).unwrap_or_else(|e| e.into_inner());
        }
        *busy = true;
        CompileGuard(Arc::clone(self))
    }
}

impl Drop for CompileGuard {
    fn drop(&mut self) {
        *lock(&self.0.busy) = false;
        self.0.cv.notify_one();
    }
}

const QUANTUMULT_APIS: [&str; 3] = ["$task.fetch", "$prefs.", "$notify("];
const SURGE_APIS: [&str; 3] = ["$httpClient", "$persistentStore", "$notification"];

/// Scripts written for both clients tell them apart by whether `$task` exists, and the Surge side is the one that works here.
fn quantumult_only(source: &str) -> bool {
    let uses = |names: &[&str]| names.iter().any(|name| source.contains(name));
    uses(&QUANTUMULT_APIS) && !uses(&SURGE_APIS)
}

pub struct QuickJs {
    store: Arc<Store>,
    trust: Arc<ArcSwap<TrustStore>>,
    default_compile_limit: usize,
    compile_gate: Arc<CompileGate>,
    /// Charges the body in an input whose caller brings no pool.
    inputs: Arc<BodyPool>,
}

impl QuickJs {
    pub fn new(home: Arc<HomeDir>, trust: Arc<ArcSwap<TrustStore>>) -> Arc<QuickJs> {
        let defaults = Limits::defaults_for(LimitsProfile::current());
        Arc::new(QuickJs {
            store: Store::new(home),
            trust,
            default_compile_limit: script_slot_bytes(
                defaults.script_memory as usize,
                defaults.script_concurrency,
            ),
            compile_gate: Arc::new(CompileGate::default()),
            inputs: BodyPool::new(usize::try_from(defaults.body_buffer).unwrap_or(1)),
        })
    }

    pub fn flush(&self) {
        self.store.flush();
    }

    fn new_batch(&self, memory_limit: usize) -> QuickJsBatch {
        QuickJsBatch {
            store: self.store.clone(),
            trust: self.trust.clone(),
            compile_gate: self.compile_gate.clone(),
            inputs: self.inputs.clone(),
            memory_limit,
            checker: None,
        }
    }
}

impl ScriptRuntime for QuickJs {
    fn compile(&self, name: &str, source: &[u8]) -> Result<Arc<dyn ScriptProgram>, CompileError> {
        self.new_batch(self.default_compile_limit)
            .compile(name, source)
    }

    fn batch(&self) -> Option<Box<dyn ScriptBatch>> {
        Some(Box::new(self.new_batch(self.default_compile_limit)))
    }

    fn batch_with_limit(&self, memory_limit: usize) -> Option<Box<dyn ScriptBatch>> {
        Some(Box::new(self.new_batch(memory_limit)))
    }
}

struct QuickJsBatch {
    inputs: Arc<BodyPool>,
    store: Arc<Store>,
    trust: Arc<ArcSwap<TrustStore>>,
    compile_gate: Arc<CompileGate>,
    memory_limit: usize,
    /// Drop order matters: `Context` -> `Runtime` -> `CompileGuard` so the compile mutex is
    /// released only after the QuickJS syntax-check runtime is destroyed.
    checker: Option<(Context, Runtime, CompileGuard)>,
}

impl ScriptBatch for QuickJsBatch {
    fn compile(
        &mut self,
        _name: &str,
        source: &[u8],
    ) -> Result<Arc<dyn ScriptProgram>, CompileError> {
        let text = std::str::from_utf8(source)
            .map_err(|err| CompileError(err.to_string()))?
            .to_string();
        let (context, _, _) = match &self.checker {
            Some(triple) => triple,
            None => {
                let fail = |err: &dyn std::fmt::Display| CompileError(err.to_string());
                let guard = self.compile_gate.acquire();
                let runtime = Runtime::new().map_err(|err| fail(&err))?;
                runtime.set_memory_limit(self.memory_limit);
                let context = Context::full(&runtime).map_err(|err| fail(&err))?;
                self.checker.insert((context, runtime, guard))
            }
        };
        check_syntax_in(context, &text)?;
        Ok(Arc::new(Program {
            compiled: Arc::new(run::Compiled::new(quantumult_only(&text), text)),
            store: self.store.clone(),
            trust: self.trust.clone(),
            inputs: self.inputs.clone(),
        }))
    }
}

fn check_syntax_in(context: &Context, source: &str) -> Result<(), CompileError> {
    let literal = serde_json::to_string(source).map_err(|err| CompileError(err.to_string()))?;
    context.with(|ctx| {
        ctx.eval::<rquickjs::Value<'_>, _>(format!("new Function({literal})"))
            .catch(&ctx)
            .map(|_| ())
            .map_err(|err| CompileError(run::describe(&err)))
    })
}

struct Program {
    inputs: Arc<BodyPool>,
    compiled: Arc<run::Compiled>,
    store: Arc<Store>,
    trust: Arc<ArcSwap<TrustStore>>,
}

#[async_trait]
impl ScriptProgram for Program {
    async fn run(&self, mut invocation: ScriptInvocation) -> Result<ScriptResult, ScriptError> {
        let pool = invocation.input_pool.take();
        let pool = pool.unwrap_or_else(|| self.inputs.clone());
        let trust = invocation
            .trust
            .clone()
            .unwrap_or_else(|| self.trust.load_full());
        run::execute(
            self.compiled.clone(),
            self.store.clone(),
            trust,
            &pool,
            invocation,
        )
        .await
    }
}

#[cfg(test)]
mod tests;
