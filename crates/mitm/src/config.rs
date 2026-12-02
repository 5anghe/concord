use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

pub use concord_config::mitm::MitmSection as RawConfig;
use concord_config::mitm::text::quote;
use concord_config::mitm::{HostEntryDef, IssueKind, Items, LineError, MitmDef, MitmLine, Read};
use serde::Serialize;

use crate::hostlist::{HostList, hosts_view};
use crate::limits::{Limits, Resolve, script_slot_bytes};
use crate::rules::{
    FileRecord, PreparedResources, ResourceDir, Rules, compile_body_rewrite,
    compile_header_rewrite, compile_map_local, compile_url_rewrite,
};
use crate::script::{ScriptBatch, ScriptHost, ScriptProgram, compile_script};
use crate::sources::SourceList;
use crate::view::{LineView, SourcesView};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Issue {
    pub index: usize,
    pub kind: IssueKind,
    pub message: String,
}

pub struct ParseEnv {
    pub resources: ResourceDir,
    pub scripts: Arc<ScriptHost>,
}

pub struct Config {
    pub enable: bool,
    pub decrypt_tls: bool,
    pub ca_fingerprint: String,
    pub hosts: HostList,
    pub skip_server_cert_verify: bool,
    pub skip_verify_hosts: HostList,
    pub(crate) sources: SourceList,
    pub auto_quic_block: bool,
    pub h2: bool,
    pub limits: Limits,
    pub(crate) rules: Rules,
    /// Plain HTTP on port 80 is read whatever its host while a rule can act on a request, as
    /// Surge's HTTP engine reads it without a hostname entry.
    pub(crate) plain_http: bool,
    def: Arc<MitmDef>,
    resources: Arc<Resources>,
}

struct LineIssue {
    text: String,
    unread: bool,
}

/// What the files a section consulted in the resources directory held as compiling read them,
/// and the script runtime generation that compiled its scripts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Resources {
    dir: PathBuf,
    runtime: u64,
    files: Vec<FileRecord>,
}

/// The spelling, consulted resources and errors of the section currently in force.
pub(crate) struct Applied {
    def: Arc<MitmDef>,
    resources: Arc<Resources>,
    errors: Vec<LineIssue>,
}

impl Applied {
    pub(crate) fn compiles_from(
        &self,
        def: &MitmDef,
        env: &ParseEnv,
        prepared: &PreparedResources,
    ) -> bool {
        self.def.written_the_same(def) && self.resources.still_matches(env, prepared)
    }

    pub(crate) fn errors(&self, unread: bool) -> Vec<String> {
        self.errors
            .iter()
            .filter(|issue| unread || !issue.unread)
            .map(|issue| issue.text.clone())
            .collect()
    }
}

impl Resources {
    pub(crate) fn still_matches(&self, env: &ParseEnv, prepared: &PreparedResources) -> bool {
        self.dir == env.resources.path()
            && self.runtime == env.scripts.generation()
            && self.files.iter().all(|record| {
                prepared
                    .seen(&record.file)
                    .is_some_and(|live| record.seen == live)
            })
    }
}

/// What a line put in force and what of it could not be read or compiled: a hostname or
/// source line has both when some of its items apply. `unread` marks an error the section's
/// reading found, before any compiling.
struct LineRead {
    view: Option<LineView>,
    error: Option<LineError>,
    unread: bool,
}

/// The list, then the line's index, text and module.
type Visit<'a> = dyn FnMut(&'static str, usize, &str, Option<&str>, LineRead) + 'a;

fn items<T>(read: &Items<T>, view: Option<LineView>) -> LineRead {
    LineRead {
        view,
        error: read.error.clone(),
        unread: true,
    }
}

fn compiled<D, R>(
    read: &Read<D>,
    compile: impl FnOnce(&D) -> Result<R, LineError>,
    add: impl FnOnce(R) -> LineView,
) -> LineRead {
    let (view, error, unread) = match read.as_ref().map(compile) {
        Err(err) => (None, Some(err.clone()), true),
        Ok(Err(err)) => (None, Some(err), false),
        Ok(Ok(rule)) => (Some(add(rule)), None, false),
    };
    LineRead {
        view,
        error,
        unread,
    }
}

fn each<T>(
    key: &'static str,
    lines: &[MitmLine<T>],
    visit: &mut Visit<'_>,
    mut read: impl FnMut(&T, Option<&Arc<str>>) -> LineRead,
) {
    for line in lines {
        visit(
            key,
            line.index,
            &line.text,
            line.origin.as_deref(),
            read(&line.read, line.origin.as_ref()),
        );
    }
}

fn read_hosts(list: &mut HostList, read: &Items<HostEntryDef>) -> LineRead {
    list.extend_entries(&read.items);
    items(read, hosts_view(read))
}

pub(crate) struct CompiledSection {
    pub config: Config,
    pub applied: Applied,
    pub newly_compiled: Vec<([u8; 32], Arc<dyn ScriptProgram>)>,
}

impl Config {
    fn from_limits(def: &MitmDef, limits: Limits) -> Config {
        Config {
            enable: def.enable,
            decrypt_tls: def.decrypt_tls.unwrap_or(true),
            ca_fingerprint: normalize_fingerprint(&def.ca_fingerprint),
            hosts: HostList::default(),
            skip_server_cert_verify: def.skip_server_cert_verify,
            skip_verify_hosts: HostList::default(),
            sources: SourceList::default(),
            auto_quic_block: def.auto_quic_block.unwrap_or(true),
            h2: def.h2,
            limits,
            rules: Rules::default(),
            plain_http: false,
            def: Arc::default(),
            resources: Arc::default(),
        }
    }

    /// Puts each line of `def` in force, list by list, and hands it with how it read to `visit`.
    fn add_lines(
        &mut self,
        def: &MitmDef,
        env: &ParseEnv,
        script_batch: Option<Box<dyn ScriptBatch>>,
        prepared: &PreparedResources,
        newly_compiled: &mut Vec<([u8; 32], Arc<dyn ScriptProgram>)>,
        visit: &mut Visit<'_>,
    ) -> Resources {
        let runtime = env.scripts.generation();
        each("hostname", &def.hostname, visit, |read, _| {
            read_hosts(&mut self.hosts, read)
        });
        each(
            "hostname-disabled",
            &def.hostname_disabled,
            visit,
            |read, _| {
                self.hosts.remove_entries(&read.items);
                items(read, hosts_view(read))
            },
        );
        each(
            "skip-server-cert-verify-hostname",
            &def.skip_server_cert_verify_hostname,
            visit,
            |read, _| read_hosts(&mut self.skip_verify_hosts, read),
        );
        each(
            "client-source-address",
            &def.client_source_address,
            visit,
            |read, _| {
                let entries = self.sources.add(&read.items);
                let view =
                    (!entries.is_empty()).then_some(LineView::Sources(SourcesView { entries }));
                items(read, view)
            },
        );
        let files = self.add_rules(def, env, script_batch, prepared, newly_compiled, visit);
        Resources {
            dir: env.resources.path().to_path_buf(),
            runtime,
            files,
        }
    }

    fn add_rules(
        &mut self,
        def: &MitmDef,
        env: &ParseEnv,
        mut script_batch: Option<Box<dyn ScriptBatch>>,
        prepared: &PreparedResources,
        newly_compiled: &mut Vec<([u8; 32], Arc<dyn ScriptProgram>)>,
        visit: &mut Visit<'_>,
    ) -> Vec<FileRecord> {
        let rules = &mut self.rules;
        let mut files = Vec::new();
        each("url-rewrite", &def.url_rewrite, visit, |read, module| {
            compiled(read, compile_url_rewrite, |mut rule| {
                rule.module = module.cloned();
                let view = rule.view();
                rules.url_rewrites.push(rule);
                view
            })
        });
        each(
            "header-rewrite",
            &def.header_rewrite,
            visit,
            |read, module| {
                compiled(read, compile_header_rewrite, |mut rule| {
                    rule.module = module.cloned();
                    let view = rule.view();
                    rules.header_rewrites.push(rule);
                    view
                })
            },
        );
        each("body-rewrite", &def.body_rewrite, visit, |read, module| {
            compiled(
                read,
                |def| compile_body_rewrite(def, prepared, &mut files),
                |mut rule| {
                    rule.module = module.cloned();
                    let view = rule.view();
                    rules.body_rewrites.push(Arc::new(rule));
                    view
                },
            )
        });
        each("map-local", &def.map_local, visit, |read, module| {
            compiled(
                read,
                |def| compile_map_local(def, prepared, &mut files),
                |(mut rule, view)| {
                    rule.module = module.cloned();
                    rules.map_locals.push(rule);
                    view
                },
            )
        });
        each(
            "request-body-mock",
            &def.request_body_mock,
            visit,
            |read, module| {
                compiled(
                    read,
                    |def| compile_map_local(def, prepared, &mut files),
                    |(mut rule, view)| {
                        rule.module = module.cloned();
                        rules.request_mocks.push(rule);
                        view
                    },
                )
            },
        );
        for line in &def.script {
            let line_read = match &line.read {
                Read::Err(err) => LineRead {
                    view: None,
                    error: Some(err.clone()),
                    unread: true,
                },
                Read::Ok(script_def) => match compile_script(
                    script_def,
                    &env.scripts,
                    &mut files,
                    &mut script_batch,
                    prepared,
                    newly_compiled,
                ) {
                    Ok(mut script) => {
                        script.module = line.origin.clone();
                        let view = script.view();
                        rules.scripts.push(Arc::new(script));
                        LineRead {
                            view: Some(view),
                            error: None,
                            unread: false,
                        }
                    }
                    Err(err) => LineRead {
                        view: None,
                        error: Some(err),
                        unread: false,
                    },
                },
            };
            visit(
                "script",
                line.index,
                &line.text,
                line.origin.as_deref(),
                line_read,
            );
        }
        files
    }

    /// Whether `other` puts the same section in force from the same resource contents.
    pub fn same(&self, other: &Config) -> bool {
        self.def.reads_the_same(&other.def) && self.resources == other.resources
    }

    pub fn script_names(&self) -> Vec<&str> {
        self.rules
            .scripts
            .iter()
            .map(|script| script.name.as_str())
            .collect()
    }
}

/// Single candidate preparation object carrying resolved limits, single-read resources, compiled
/// section artifacts, and validation diagnostics. Both `validate` and `apply` consume from this
/// same object so their limit resolution, resource reads, and QuickJS compile slot limits cannot
/// diverge.
pub(crate) struct PreparedCandidate {
    pub(crate) compiled: CompiledSection,
    pub(crate) validation: Validation,
}

impl PreparedCandidate {
    pub(crate) fn prepare(
        def: MitmDef,
        profile: crate::limits::LimitsProfile,
        env: &ParseEnv,
        inline_files: &std::collections::HashMap<String, Vec<u8>>,
    ) -> Self {
        let resolved = def.limits.resolve_for(profile);
        let prepared = PreparedResources::read(&def, &env.resources, inline_files);
        Self::prepare_with_resolved(def, profile, resolved, env, &prepared)
    }

    pub(crate) fn prepare_with_resolved(
        def: MitmDef,
        profile: crate::limits::LimitsProfile,
        resolved: Result<Limits, crate::limits::LimitError>,
        env: &ParseEnv,
        prepared: &PreparedResources,
    ) -> Self {
        let mut validation = Validation::default();
        let limits = match resolved {
            Ok(limits) => limits,
            Err(err) => {
                validation
                    .issues
                    .entry("limits".to_string())
                    .or_default()
                    .push(Issue {
                        index: 0,
                        kind: IssueKind::Syntax,
                        message: err.to_string(),
                    });
                Limits::defaults_for(profile)
            }
        };
        let mut config = Config::from_limits(&def, limits);
        let compile_slot = script_slot_bytes(
            config.limits.script_memory as usize,
            config.limits.script_concurrency,
        );
        let script_batch = env.scripts.batch_with_limit(compile_slot);
        let mut errors = Vec::new();
        let mut newly_compiled = Vec::new();
        let resources = Arc::new(config.add_lines(
            &def,
            env,
            script_batch,
            prepared,
            &mut newly_compiled,
            &mut |key, index, text, origin, read| {
                if let Some(err) = read.error {
                    let line = format!("{key} {}: {err}", quote(text));
                    errors.push(LineIssue {
                        text: match origin {
                            Some(module) => format!("module {module}: {line}"),
                            None => line,
                        },
                        unread: read.unread,
                    });
                    validation
                        .issues
                        .entry(key.to_string())
                        .or_default()
                        .push(Issue {
                            index,
                            kind: err.kind,
                            message: err.message,
                        });
                }
                if let Some(view) = read.view {
                    validation
                        .views
                        .entry(key.to_string())
                        .or_default()
                        .push(LineEntry { index, view });
                }
            },
        ));
        let def = Arc::new(def);
        config.resources = resources.clone();
        config.def = def.clone();
        config.hosts.index();
        config.skip_verify_hosts.index();
        config.rules.index();
        config.plain_http = config.rules.acts_on_requests();
        let applied = Applied {
            def,
            resources,
            errors,
        };
        PreparedCandidate {
            compiled: CompiledSection {
                config,
                applied,
                newly_compiled,
            },
            validation,
        }
    }
}

/// By list, the lines that cannot be read, and how each line in force reads; a line some of
/// whose items apply is in both.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Validation {
    pub issues: BTreeMap<String, Vec<Issue>>,
    pub views: BTreeMap<String, Vec<LineEntry>>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct LineEntry {
    pub index: usize,
    pub view: LineView,
}

#[cfg(test)]
pub fn check(raw: &RawConfig, env: &ParseEnv) -> Validation {
    check_def_for(
        &MitmDef::read(raw),
        env,
        crate::limits::LimitsProfile::current(),
    )
}

pub(crate) fn check_def(def: &MitmDef, env: &ParseEnv) -> Validation {
    check_def_for(def, env, crate::limits::LimitsProfile::current())
}

pub(crate) fn check_def_for(
    def: &MitmDef,
    env: &ParseEnv,
    profile: crate::limits::LimitsProfile,
) -> Validation {
    PreparedCandidate::prepare(def.clone(), profile, env, &std::collections::HashMap::new())
        .validation
}

/// Upper-case hex pairs joined by colons.
pub fn normalize_fingerprint(text: &str) -> String {
    let hex: String = text
        .trim()
        .chars()
        .filter(|c| *c != ':' && *c != ' ')
        .collect::<String>()
        .to_uppercase();
    let mut pairs = Vec::with_capacity(hex.len() / 2 + 1);
    let mut rest = hex.as_str();
    while rest.len() > 2 {
        let (pair, tail) = rest.split_at(2);
        pairs.push(pair);
        rest = tail;
    }
    if !rest.is_empty() {
        pairs.push(rest);
    }
    pairs.join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> (tempfile::TempDir, ParseEnv) {
        let home = tempfile::tempdir().unwrap();
        let env = ParseEnv {
            resources: ResourceDir::from_dir(home.path().join("resources")),
            scripts: Arc::new(ScriptHost::default()),
        };
        (home, env)
    }

    fn lines(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn check_names_the_item_of_a_hostname_line() {
        let (_home, env) = env();
        let raw = RawConfig {
            hostname: lines(&["b.test", "a.test, bad host"]),
            ..RawConfig::default()
        };
        let issues = check(&raw, &env).issues;
        let want = vec![Issue {
            index: 1,
            kind: IssueKind::Invalid,
            message: "\"bad host\": unsupported character U+0020".to_string(),
        }];
        assert_eq!(issues, BTreeMap::from([("hostname".to_string(), want)]));
    }

    #[test]
    fn validate_names_the_lines_of_each_list() {
        let (_home, env) = env();
        let raw = RawConfig {
            hostname: lines(&["a.test"]),
            url_rewrite: lines(&["^ok _ reject", "(broken _ reject", "# note"]),
            ..RawConfig::default()
        };
        let issues = check(&raw, &env).issues;
        assert_eq!(issues.len(), 1);
        assert_eq!(issues["url-rewrite"].len(), 1);
        assert_eq!(issues["url-rewrite"][0].index, 1);
    }

    fn parse_candidate(raw: RawConfig, env: &ParseEnv) -> (Config, Vec<String>) {
        let candidate = PreparedCandidate::prepare(
            MitmDef::read(&raw),
            crate::limits::LimitsProfile::current(),
            env,
            &std::collections::HashMap::new(),
        );
        if let Some(issues) = candidate.validation.issues.get("limits") {
            let mut config = Config::from_limits(
                &MitmDef::default(),
                Limits::defaults_for(crate::limits::LimitsProfile::current()),
            );
            config.enable = false;
            return (
                config,
                issues.iter().map(|issue| issue.message.clone()).collect(),
            );
        }
        (
            candidate.compiled.config,
            candidate.compiled.applied.errors(true),
        )
    }

    #[test]
    fn parse_names_the_bad_line() {
        let (_home, env) = env();
        let raw = RawConfig {
            url_rewrite: lines(&["# comment", "", "^ok _ reject", "broken"]),
            map_local: lines(&["^x data-type=nope"]),
            ..RawConfig::default()
        };
        let (_, errors) = parse_candidate(raw, &env);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(
            errors[0].contains("url-rewrite \"broken\""),
            "{}",
            errors[0]
        );
        assert!(errors[1].contains("map-local"), "{}", errors[1]);
    }

    #[test]
    fn a_profile_section_leaves_the_lines_it_cannot_read_to_its_load() {
        let (_home, env) = env();
        let raw = RawConfig {
            enable: true,
            url_rewrite: lines(&["broken"]),
            map_local: lines(&["^x data=missing.json"]),
            ..RawConfig::default()
        };
        let def = MitmDef::read(&raw);
        let candidate = PreparedCandidate::prepare(
            def,
            crate::limits::LimitsProfile::current(),
            &env,
            &std::collections::HashMap::new(),
        );
        let errors = candidate.compiled.applied.errors(false);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].starts_with("map-local"), "{}", errors[0]);
        let (_, errors) = parse_candidate(raw, &env);
        assert_eq!(errors.len(), 2, "{errors:?}");
    }

    #[test]
    fn a_line_a_module_wrote_names_the_module() {
        let (_home, env) = env();
        let raw = RawConfig {
            enable: true,
            map_local: lines(&["^x data=missing.json"]),
            ..RawConfig::default()
        };
        let mut def = MitmDef::read(&raw);
        def.mark_origin(&"Sample (7)".into());
        let candidate = PreparedCandidate::prepare(
            def,
            crate::limits::LimitsProfile::current(),
            &env,
            &std::collections::HashMap::new(),
        );
        let errors = candidate.compiled.applied.errors(false);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].starts_with("module Sample (7): map-local"),
            "{}",
            errors[0]
        );
    }

    #[test]
    fn defaults_follow_the_go_core() {
        let (_home, env) = env();
        let (config, errors) = parse_candidate(
            RawConfig {
                enable: true,
                ..RawConfig::default()
            },
            &env,
        );
        assert!(errors.is_empty());
        assert!(config.decrypt_tls && config.auto_quic_block && !config.h2);
    }

    #[test]
    fn same_compares_the_section_not_the_compiled_rules() {
        let (_home, env) = env();
        let raw = RawConfig {
            enable: true,
            hostname: lines(&["a.test"]),
            ..RawConfig::default()
        };
        let (a, _) = parse_candidate(raw.clone(), &env);
        let (b, _) = parse_candidate(raw.clone(), &env);
        let (c, _) = parse_candidate(
            RawConfig {
                enable: false,
                ..raw
            },
            &env,
        );
        assert!(a.same(&b) && !a.same(&c));
    }

    #[test]
    fn same_ignores_where_comments_and_blank_lines_put_a_line() {
        let (_home, env) = env();
        let raw = RawConfig {
            enable: true,
            hostname: lines(&["a.test, b.test"]),
            url_rewrite: lines(&["^ok _ reject", "^next _ reject"]),
            ..RawConfig::default()
        };
        let (a, _) = parse_candidate(raw.clone(), &env);
        let (moved, _) = parse_candidate(
            RawConfig {
                hostname: lines(&["# hosts", "", "a.test,b.test"]),
                url_rewrite: lines(&["", "# ads", "  ^ok   _ reject", "^next _ reject"]),
                ..raw.clone()
            },
            &env,
        );
        let (swapped, _) = parse_candidate(
            RawConfig {
                url_rewrite: lines(&["^next _ reject", "^ok _ reject"]),
                ..raw.clone()
            },
            &env,
        );
        let (changed, _) = parse_candidate(
            RawConfig {
                url_rewrite: lines(&["^ok _ reject", "^other _ reject"]),
                ..raw
            },
            &env,
        );
        assert!(a.same(&moved));
        assert!(!a.same(&swapped) && !a.same(&changed));
    }

    #[test]
    fn raw_config_reads_the_wire_names_and_nulls() {
        let raw: RawConfig = serde_json::from_str(
            r#"{"enable":true,"hostname":null,"skip-server-cert-verify":true,"decrypt-tls":false,
            "ca-fingerprint":"ab","h2":true,"limits":{"max-body-size":10}}"#,
        )
        .unwrap();
        assert!(raw.enable && raw.skip_server_cert_verify && raw.h2);
        assert_eq!(raw.decrypt_tls, Some(false));
        assert_eq!(raw.limits.max_body_size, 10);
        assert!(raw.hostname.is_empty());
    }

    #[test]
    fn the_section_reads_its_hosts_and_switches() {
        let (_home, env) = env();
        let raw: RawConfig = serde_json::from_value(serde_json::json!({
            "enable": true,
            "hostname": ["-skip.a.test", "*.a.test"],
            "url-rewrite": [r"^https://x\.a\.test/ad _ reject", "broken"],
        }))
        .unwrap();
        let (config, errors) = parse_candidate(raw, &env);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(config.enable && config.auto_quic_block);
        assert!(config.hosts.matches("x.a.test", 443) && !config.hosts.matches("skip.a.test", 443));

        let raw: RawConfig = serde_json::from_value(serde_json::json!({
            "enable": true,
            "decrypt-tls": false,
            "ca-fingerprint": "aa:bb",
            "h2": true,
        }))
        .unwrap();
        let (config, _) = parse_candidate(raw, &env);
        assert!(!config.decrypt_tls && config.h2);
        assert_eq!(config.ca_fingerprint, "AA:BB");
    }

    #[test]
    fn fingerprints_normalize() {
        assert_eq!(normalize_fingerprint(" ab:cd ef "), "AB:CD:EF");
        assert_eq!(normalize_fingerprint("aabbcc"), "AA:BB:CC");
        assert_eq!(normalize_fingerprint(" AA:bb:CC "), "AA:BB:CC");
        assert_eq!(normalize_fingerprint("aa bb cc"), "AA:BB:CC");
        assert_eq!(normalize_fingerprint("AA:BB:CC:DD"), "AA:BB:CC:DD");
        assert_eq!(normalize_fingerprint("abc"), "AB:C");
        assert_eq!(normalize_fingerprint(""), "");
    }

    #[test]
    fn compile_records_resource_digests_from_read_bytes_and_not_read_scripts() {
        use concord_config::mitm::{BodyActionDef, MapLocalBody};

        let (_home, env) = env();
        let res_dir = env.resources.path();
        std::fs::create_dir_all(res_dir).unwrap();
        let small = b"small-local";
        let large = vec![b'x'; crate::rules::LOCAL_PIECE + 5];
        let large_alt = vec![b'y'; crate::rules::LOCAL_PIECE + 9];
        let b64_file = b"aGVsbG8=";
        let jq_file = b".a";
        std::fs::write(res_dir.join("small.txt"), small).unwrap();
        std::fs::write(res_dir.join("large.bin"), &large).unwrap();
        std::fs::write(res_dir.join("enc.b64"), b64_file).unwrap();
        std::fs::write(res_dir.join("f.jq"), jq_file).unwrap();
        std::fs::write(res_dir.join("bad_cron.js"), b"AA").unwrap();

        let raw: RawConfig = serde_json::from_value(serde_json::json!({
            "enable": true,
            "body-rewrite": [r"http-request-jq ^https://a\.test/ '.'"],
            "map-local": [
                r#"^https://a\.test/s data-type=file data="small.txt""#,
                r#"^https://a\.test/l data-type=file data="large.bin""#,
                r#"^https://a\.test/b data-type=base64 data="aGVsbG8=""#,
                r#"^https://a\.test/m data-type=file data="missing.txt""#,
            ],
            "script": [
                r#"BadCron = type=cron,cronexp="0 9 * *",script-path=bad_cron.js"#,
            ],
        }))
        .unwrap();
        let mut def = MitmDef::read(&raw);
        def.body_rewrite[0].read.as_mut().unwrap().action = BodyActionDef::JqFile("f.jq".into());
        def.map_local[2].read.as_mut().unwrap().body = MapLocalBody::File { base64: true };
        def.map_local[2].read.as_mut().unwrap().data = "enc.b64".into();

        let empty = std::collections::HashMap::new();
        let candidate = PreparedCandidate::prepare(
            def.clone(),
            crate::limits::LimitsProfile::current(),
            &env,
            &empty,
        );
        let applied = candidate.compiled.applied;
        let matches = |d: &MitmDef| {
            applied.compiles_from(d, &env, &PreparedResources::read(d, &env.resources, &empty))
        };
        let errors = applied.errors(true);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert_eq!(applied.resources.files.len(), 5);
        assert!(matches(&def));

        std::fs::write(res_dir.join("f.jq"), b".b").unwrap();
        assert!(!matches(&def));
        std::fs::write(res_dir.join("f.jq"), jq_file).unwrap();
        assert!(matches(&def));

        std::fs::write(res_dir.join("small.txt"), b"small-changed").unwrap();
        assert!(!matches(&def));
        std::fs::write(res_dir.join("small.txt"), small).unwrap();
        assert!(matches(&def));

        std::fs::write(res_dir.join("large.bin"), &large_alt).unwrap();
        assert!(
            matches(&def),
            "a large raw file read at answer stays matched when its content changes while staying large"
        );
        std::fs::write(res_dir.join("large.bin"), b"shrunk").unwrap();
        assert!(
            !matches(&def),
            "a large raw file that shrinks into the inline threshold must recompile"
        );
        std::fs::write(res_dir.join("large.bin"), &large).unwrap();
        assert!(matches(&def));

        std::fs::write(res_dir.join("enc.b64"), b"d29ybGQ=").unwrap();
        assert!(!matches(&def));
        std::fs::write(res_dir.join("enc.b64"), b64_file).unwrap();
        assert!(matches(&def));

        std::fs::write(res_dir.join("missing.txt"), b"appeared").unwrap();
        assert!(
            !matches(&def),
            "a previously missing file appearing must recompile"
        );
        std::fs::remove_file(res_dir.join("missing.txt")).unwrap();
        assert!(matches(&def));

        std::fs::write(res_dir.join("bad_cron.js"), b"CHANGED").unwrap();
        assert!(
            matches(&def),
            "a script that failed before reading its file stays matched"
        );

        let mut reordered = (*applied.resources).clone();
        reordered.files.reverse();
        assert!(
            reordered.still_matches(&env, &PreparedResources::read(&def, &env.resources, &empty))
        );
        std::fs::write(res_dir.join("small.txt"), b"mutated").unwrap();
        assert!(
            !reordered.still_matches(&env, &PreparedResources::read(&def, &env.resources, &empty))
        );
        std::fs::write(res_dir.join("small.txt"), small).unwrap();
        assert!(
            reordered.still_matches(&env, &PreparedResources::read(&def, &env.resources, &empty))
        );
    }
}
