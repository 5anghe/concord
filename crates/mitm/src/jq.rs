use std::collections::HashSet;
use std::fmt::Write as _;
use std::sync::{LazyLock, OnceLock};

use concord_config::mitm::text::quote;
use concord_config::mitm::{IssueKind, LineError};
use jaq_core::compile;
use jaq_core::load::parse::Def;
use jaq_core::load::{Arena, File, Loader, lex, parse};
use jaq_core::{Bind, Compiler, Ctx, Native, Vars, data, native, unwrap_valr};
use jaq_json::{Num, Val, read};

use crate::body::{BoundedText, WorkLease};

/// Maximum JSON container nesting depth counter aligned with `serde_json 1.0.154`
/// `src/de.rs:63,1375-1378` (`remaining_depth: 128`, decrementing before checking `== 0`, so up to
/// 127 nested containers are accepted and depth 128 is rejected).
pub(crate) const MAX_PARSE_DEPTH: usize = 128;

/// Explicit stack size for the dedicated jq evaluation thread, aligned with the platform default
/// main-thread stack (`8 MiB`: Linux kernel `include/uapi/linux/resource.h` `_STK_LIM = 8 * 1024 *
/// 1024` and Apple Threading Programming Guide main-thread stack size).
pub(crate) const JQ_THREAD_STACK_BYTES: usize = 8 * 1024 * 1024;

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(std::mem::size_of::<Val>() == 16);
    assert!(std::mem::size_of::<jaq_json::Map>() == 64);
};

#[cfg(target_pointer_width = "32")]
const _: () = {
    assert!(std::mem::size_of::<Val>() == 16);
    assert!(std::mem::size_of::<jaq_json::Map>() == 40);
};

type Filter = jaq_core::Filter<data::JustLut<Val>>;
type Signature = (&'static str, Box<[Bind]>);

/// A jq filter over a JSON body, as Surge's `http-request-jq` and `http-response-jq` run it.
/// Checked when read, built on first run: each built filter carries its own compiled copy of
/// the jq standard library, near a megabyte, and most of a module's filters never run.
pub(crate) struct Jq {
    filter: OnceLock<Option<Filter>>,
    code: String,
}

impl std::fmt::Debug for Jq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Jq")
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid jq expression: {0}")]
pub(crate) struct JqError(String);

impl From<JqError> for LineError {
    fn from(err: JqError) -> LineError {
        LineError::new(IssueKind::Jq, err.to_string())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum JqOutcome {
    Rewritten(String),
    NotJson,
    /// Surge keeps the body as it was when the filter gives nothing.
    Empty,
    Overflow,
    Failed(&'static str),
}

impl Jq {
    pub(crate) fn compile(code: &str) -> Result<Jq, JqError> {
        check(code)?;
        Ok(Jq {
            filter: OnceLock::new(),
            code: code.to_string(),
        })
    }

    pub(crate) fn code(&self) -> &str {
        &self.code
    }

    #[cfg(test)]
    pub(crate) fn is_built(&self) -> bool {
        self.filter.get().is_some()
    }

    /// Runs on `body` and keeps the first value it gives, as the body that replaces it.
    #[cfg(test)]
    pub(crate) fn run(&self, body: &str) -> JqOutcome {
        let mut lease = WorkLease::for_test(1 << 20);
        self.run_bounded(body, 1 << 20, &mut lease)
    }

    /// Runs on `body`, pre-checking JSON nesting depth against [`MAX_PARSE_DEPTH`], capping the
    /// serialized replacement string and its buffer capacity at `max_bytes`, and charging `lease`
    /// before growing output capacity.
    pub(crate) fn run_bounded(
        &self,
        body: &str,
        max_bytes: usize,
        lease: &mut WorkLease,
    ) -> JqOutcome {
        let Some(filter) = self.filter.get_or_init(|| build(&self.code).ok()) else {
            return JqOutcome::Failed("the filter no longer compiles");
        };
        if exceeds_json_depth(body.as_bytes(), MAX_PARSE_DEPTH) {
            return JqOutcome::NotJson;
        }
        let Ok(input) = read::parse_single(body.as_bytes()) else {
            return JqOutcome::NotJson;
        };
        let ctx = Ctx::<data::JustLut<Val>>::new(&filter.lut, Vars::new([]));
        match filter.id.run((ctx, input)).map(unwrap_valr).next() {
            None => JqOutcome::Empty,
            Some(Ok(value)) => {
                let Ok(mut out) = BoundedText::new(0, max_bytes, lease) else {
                    return JqOutcome::Overflow;
                };
                if format_val_bounded(&mut out, &value).is_err() {
                    return JqOutcome::Overflow;
                }
                JqOutcome::Rewritten(out.into_string())
            }
            // Never stringify `jaq_core::Error<Val>`: it embeds arbitrary `Val`s whose Display can
            // format an unbounded `BigInt` via `to_str_radix(10)`.
            Some(Err(_)) => JqOutcome::Failed("filter evaluation failed"),
        }
    }
}

/// Linear $O(n)$, constant-stack scan matching `jaq-json` lexer rules (`"..."` escapes and `#`
/// line comments) so deeply nested remote JSON cannot overflow the blocking thread stack.
pub(crate) fn exceeds_json_depth(bytes: &[u8], max_depth: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut in_comment = false;
    for &b in bytes {
        if in_comment {
            if b == b'\n' {
                in_comment = false;
            }
            continue;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'#' => in_comment = true,
            b'[' | b'{' => {
                depth += 1;
                if depth >= max_depth {
                    return true;
                }
            }
            b']' | b'}' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    false
}

enum FmtItem<'a> {
    Val(&'a Val),
    Str(&'static str),
}

fn format_val_bounded(out: &mut BoundedText<'_>, root: &Val) -> Result<(), ()> {
    let mut stack = vec![FmtItem::Val(root)];
    while let Some(item) = stack.pop() {
        match item {
            FmtItem::Str(s) => out.push_str(s)?,
            FmtItem::Val(val) => match val {
                Val::Null => out.push_str("null")?,
                Val::Bool(true) => out.push_str("true")?,
                Val::Bool(false) => out.push_str("false")?,
                Val::Num(n) => format_num_bounded(out, n)?,
                Val::TStr(s) => format_json_str(out, s.as_ref())?,
                Val::BStr(b) => format_byte_str(out, b.as_ref())?,
                Val::Arr(arr) => {
                    out.push('[')?;
                    stack.push(FmtItem::Str("]"));
                    for (idx, elem) in arr.iter().enumerate().rev() {
                        stack.push(FmtItem::Val(elem));
                        if idx > 0 {
                            stack.push(FmtItem::Str(","));
                        }
                    }
                }
                Val::Obj(obj) => {
                    out.push('{')?;
                    stack.push(FmtItem::Str("}"));
                    for (idx, (k, v)) in obj.iter().enumerate().rev() {
                        stack.push(FmtItem::Val(v));
                        stack.push(FmtItem::Str(":"));
                        stack.push(FmtItem::Val(k));
                        if idx > 0 {
                            stack.push(FmtItem::Str(","));
                        }
                    }
                }
            },
        }
    }
    Ok(())
}

fn format_num_bounded(out: &mut BoundedText<'_>, num: &Num) -> Result<(), ()> {
    match num {
        Num::Int(_) | Num::Float(_) => write!(out, "{num}").map_err(|_| ()),
        Num::Dec(s) => out.push_str(s),
        Num::BigInt(bi) => {
            let bits = bi.bits();
            if bits == 0 {
                return out.push('0');
            }
            let neg = *num < Num::Int(0);
            let min_digits =
                usize::try_from(u128::from(bits.saturating_sub(1)) * 30_102_999 / 100_000_000 + 1)
                    .unwrap_or(usize::MAX);
            if min_digits.saturating_add(usize::from(neg)) > out.remaining() {
                return Err(());
            }
            format_bigint_limbs(out, neg, bi.magnitude().iter_u32_digits().collect())
        }
    }
}

/// Formats `BigInt` limbs directly into `out` without `to_string()`/`to_str_radix()`.
fn format_bigint_limbs(
    out: &mut BoundedText<'_>,
    neg: bool,
    mut limbs: Vec<u32>,
) -> Result<(), ()> {
    if neg {
        out.push('-')?;
    }
    let digit_start = out.len();
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
    while !limbs.is_empty() {
        let mut rem: u64 = 0;
        for limb in limbs.iter_mut().rev() {
            let cur = (rem << 32) | u64::from(*limb);
            *limb = (cur / 1_000_000_000) as u32;
            rem = cur % 1_000_000_000;
        }
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        if limbs.is_empty() {
            let mut v = rem as u32;
            if v == 0 {
                out.push('0')?;
            } else {
                while v > 0 {
                    out.push((b'0' + (v % 10) as u8) as char)?;
                    v /= 10;
                }
            }
        } else {
            let mut v = rem as u32;
            for _ in 0..9 {
                out.push((b'0' + (v % 10) as u8) as char)?;
                v /= 10;
            }
        }
    }
    out.reverse_tail_ascii(digit_start);
    Ok(())
}

fn format_json_str(out: &mut BoundedText<'_>, bytes: &[u8]) -> Result<(), ()> {
    out.push('"')?;
    for chunk in bytes.utf8_chunks() {
        for ch in chunk.valid().chars() {
            match ch {
                '"' => out.push_str(r#"\""#)?,
                '\\' => out.push_str(r#"\\"#)?,
                '\u{0008}' => out.push_str(r#"\b"#)?,
                '\u{000c}' => out.push_str(r#"\f"#)?,
                '\n' => out.push_str(r#"\n"#)?,
                '\r' => out.push_str(r#"\r"#)?,
                '\t' => out.push_str(r#"\t"#)?,
                c if (c as u32) < 0x20 || c == '\u{007f}' => {
                    write!(out, "\\u{:04x}", c as u32).map_err(|_| ())?;
                }
                c => out.push(c)?,
            }
        }
        if !chunk.invalid().is_empty() {
            out.push('\u{FFFD}')?;
        }
    }
    out.push('"')
}

/// Formats `Val::BStr` matching `jaq-json 2.0.3` `src/write.rs:20-32,60-66` (`b"..."` with
/// byte-by-byte escaping).
fn format_byte_str(out: &mut BoundedText<'_>, bytes: &[u8]) -> Result<(), ()> {
    out.push_str("b\"")?;
    for &b in bytes {
        match b {
            0x08 => out.push_str(r#"\b"#)?,
            0x0c => out.push_str(r#"\f"#)?,
            b'\t' => out.push_str(r#"\t"#)?,
            b'\n' => out.push_str(r#"\n"#)?,
            b'\r' => out.push_str(r#"\r"#)?,
            b'\\' => out.push_str(r#"\\"#)?,
            b'"' => out.push_str(r#"\""#)?,
            0x00..=0x1F | 0x7F..=0xFF => {
                write!(out, "\\x{b:02x}").map_err(|_| ())?;
            }
            c => out.push(char::from(c))?,
        }
    }
    out.push('"')
}

#[cfg(test)]
thread_local! {
    static FROMJSON_PARSER_PULLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn parse_fromjson_stream(bytes: bytes::Bytes) -> impl Iterator<Item = jaq_json::ValR> {
    jaq_json::bytes_valrs(bytes, |slice| {
        let mut iter = read::parse_many(slice).inspect(|_| {
            #[cfg(test)]
            FROMJSON_PARSER_PULLS.with(|c| c.set(c.get() + 1));
        });
        let mut failed = false;
        Box::new(std::iter::from_fn(move || {
            if failed {
                return None;
            }
            let next = iter.next()?;
            if next.is_err() {
                failed = true;
            }
            Some(next.map_err(|_| jaq_json::Error::str("cannot parse as JSON")))
        }))
    })
}

fn bounded_fromjson() -> native::Filter<Native<data::JustLut<Val>>> {
    native::run((
        "fromjson",
        native::v(0),
        |cv: (Ctx<'_, data::JustLut<Val>>, Val)| -> jaq_core::ValXs<'_, Val> {
            let bytes = match &cv.1 {
                Val::TStr(s) => (**s).clone(),
                _ => {
                    return jaq_core::box_iter::box_once(Err(jaq_core::Exn::from(
                        jaq_json::Error::str("cannot parse non-string as JSON"),
                    )));
                }
            };
            if exceeds_json_depth(&bytes, MAX_PARSE_DEPTH) {
                return jaq_core::box_iter::box_once(Err(jaq_core::Exn::from(
                    jaq_json::Error::str("JSON nesting depth limit exceeded"),
                )));
            }
            Box::new(parse_fromjson_stream(bytes).map(|res| res.map_err(jaq_core::Exn::from)))
        },
    ))
}

fn native_funs() -> impl Iterator<Item = native::Filter<Native<data::JustLut<Val>>>> {
    jaq_core::funs()
        .chain(jaq_std::funs())
        .chain(jaq_json::funs().filter(|(name, _, _)| *name != "fromjson"))
        .chain(std::iter::once(bounded_fromjson()))
}

/// Checks syntax and name resolution using prelude and native signatures without compiling
/// the prelude's bodies; `Compiler::compile` never inspects those bodies for the main term.
fn check(code: &str) -> Result<(), JqError> {
    let arena = Arena::default();
    let modules = Loader::new(std::iter::empty())
        .load(&arena, File { code, path: () })
        .map_err(|errors| load_error(code, errors))?;
    let funs = check_funs()
        .iter()
        .map(|(name, args)| (*name, args.clone(), ()));
    compile::Compiler::<&str, ()>::default()
        .with_funs(funs)
        .compile(modules)
        .map(drop)
        .map_err(compile_error)
}

fn check_funs() -> &'static [Signature] {
    static FUNS: LazyLock<Vec<Signature>> = LazyLock::new(|| {
        let mut seen = HashSet::new();
        let prelude_sigs = prelude().iter().map(|def| {
            let args: Box<[Bind]> = def
                .args
                .iter()
                .map(|arg| {
                    if arg.starts_with('$') {
                        Bind::Var(())
                    } else {
                        Bind::Fun(())
                    }
                })
                .collect();
            (def.name, args)
        });
        let native_sigs = native_funs().map(|(name, args, _)| (name, args));
        prelude_sigs
            .chain(native_sigs)
            .filter(|(name, args)| seen.insert((*name, args.len())))
            .collect()
    });
    &FUNS
}

fn build(code: &str) -> Result<Filter, JqError> {
    let arena = Arena::default();
    let modules = Loader::new(prelude().iter().cloned())
        .load(&arena, File { code, path: () })
        .map_err(|errors| load_error(code, errors))?;
    Compiler::default()
        .with_funs(native_funs())
        .compile(modules)
        .map_err(compile_error)
}

/// The definitions every filter is loaded with, parsed once rather than for each of the
/// filters a module lists.
fn prelude() -> &'static [Def<&'static str>] {
    static PRELUDE: LazyLock<Vec<Def<&'static str>>> = LazyLock::new(|| {
        jaq_core::defs()
            .chain(jaq_std::defs())
            .chain(jaq_json::defs())
            .chain(jq_defs())
            .collect()
    });
    &PRELUDE
}

/// jq 1.7 builtins that jaq leaves out: the SQL-style operators, the stream conversions and
/// the CSV and TSV formats.
fn jq_defs() -> impl Iterator<Item = Def<&'static str>> {
    jaq_core::load::parse(include_str!("jq.jq"), |p| p.defs())
        .unwrap_or_default()
        .into_iter()
}

fn near(code: &str, rest: &str) -> String {
    let at = code.len().saturating_sub(rest.len());
    match code.get(at..).map(str::trim) {
        Some(tail) if !tail.is_empty() => {
            let shown: String = tail.chars().take(24).collect();
            format!(" near {}", quote(&shown))
        }
        _ => " at the end".to_string(),
    }
}

fn load_error(code: &str, errors: jaq_core::load::Errors<&str, ()>) -> JqError {
    let mut messages = Vec::new();
    for (_, error) in errors {
        match error {
            jaq_core::load::Error::Io(items) => {
                messages.extend(
                    items
                        .into_iter()
                        .map(|(path, err)| format!("{path}: {err}")),
                );
            }
            jaq_core::load::Error::Lex(items) => {
                messages.extend(items.into_iter().map(|(expect, rest): lex::Error<&str>| {
                    format!("expected {}{}", expect.as_str(), near(code, rest))
                }));
            }
            jaq_core::load::Error::Parse(items) => {
                messages.extend(items.into_iter().map(|(expect, rest): parse::Error<&str>| {
                    format!("expected {}{}", expect.as_str(), near(code, rest))
                }));
            }
        }
    }
    JqError(messages.join("; "))
}

fn compile_error(errors: compile::Errors<&str, ()>) -> JqError {
    let names: Vec<String> = errors
        .into_iter()
        .flat_map(|(_, undefined)| undefined)
        .map(|(name, kind)| match kind {
            compile::Undefined::Filter(arity) => format!("{name}/{arity}"),
            other => format!("{} {name}", other.as_str()),
        })
        .collect();
    JqError(format!("undefined {}", names.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_filter_is_checked_when_read_and_built_on_its_first_run() {
        assert!(Jq::compile("nosuchfunction(1)").is_err());
        let jq = Jq::compile(".a").unwrap();
        assert!(!jq.is_built());
        assert_eq!(jq.run(r#"{"a":1}"#), JqOutcome::Rewritten("1".to_string()));
        assert!(jq.is_built());
    }

    fn rewrite(code: &str, body: &str) -> JqOutcome {
        Jq::compile(code)
            .unwrap_or_else(|err| panic!("{code}: {err}"))
            .run(body)
    }

    fn rewritten(text: &str) -> JqOutcome {
        JqOutcome::Rewritten(text.to_string())
    }

    #[test]
    fn module_filters_rewrite_bodies_in_place() {
        let cases = [
            (".dt = []", r#"{"dt":[1,2],"v":1}"#, r#"{"dt":[],"v":1}"#),
            (
                ".dt.hot = [] | .dt.recommand = [] | .dt.bannerList = []",
                r#"{"dt":{"hot":[1],"recommand":[2],"bannerList":[3],"keep":"é\"\n"}}"#,
                r#"{"dt":{"hot":[],"recommand":[],"bannerList":[],"keep":"é\"\n"}}"#,
            ),
            (
                "del(.reskinConfig.sidebarExSquareStyle.moreList, .reskinConfig.sidebarExSquareStyle.topList)",
                r#"{"reskinConfig":{"sidebarExSquareStyle":{"moreList":[1],"topList":[2],"x":3}}}"#,
                r#"{"reskinConfig":{"sidebarExSquareStyle":{"x":3}}}"#,
            ),
            (
                r#".headers |= with_entries(select(.key | test("^X-") | not))"#,
                r#"{"headers":{"X-A":"1","Accept":"*/*"}}"#,
                r#"{"headers":{"Accept":"*/*"}}"#,
            ),
            (".[0]", "[{\"a\":1},2]", r#"{"a":1}"#),
            (
                r#"def filter_nodes: map(if .data.componentId? and (.data.componentId | type == "string") and (.data.componentId | (contains("tpp_banner") or . == "tpp_guess_like")) then empty else .nodes |= (if . then filter_nodes else . end) end); .data.nodes |= (if . then filter_nodes else . end)"#,
                r#"{"data":{"nodes":[{"data":{"componentId":"tpp_banner_x"}},{"data":{"componentId":"keep"},"nodes":[{"data":{"componentId":"tpp_guess_like"}},{"data":{}}]}]}}"#,
                r#"{"data":{"nodes":[{"data":{"componentId":"keep"},"nodes":[{"data":{},"nodes":null}]}]}}"#,
            ),
        ];
        for (code, body, want) in cases {
            assert_eq!(rewrite(code, body), rewritten(want), "{code}");
        }
    }

    #[test]
    fn a_body_that_is_not_json_or_gives_nothing_is_kept() {
        assert_eq!(rewrite(".a = 1", "<html>"), JqOutcome::NotJson);
        assert_eq!(rewrite(".a = 1", ""), JqOutcome::NotJson);
        assert_eq!(rewrite("empty", "{}"), JqOutcome::Empty);
        assert!(matches!(rewrite(".a.b", "[1]"), JqOutcome::Failed(_)));
        assert_eq!(rewrite(".[]", "[1,2]"), rewritten("1"));
    }

    #[test]
    fn a_bad_expression_says_what_is_wrong() {
        let err = Jq::compile(".a = ").unwrap_err().to_string();
        assert!(err.contains("at the end"), "{err}");
        let err = Jq::compile(".a | nosuchfn(1)").unwrap_err().to_string();
        assert!(err.contains("nosuchfn/1"), "{err}");
        let err = Jq::compile(".a ]").unwrap_err().to_string();
        assert!(err.starts_with("invalid jq expression"), "{err}");
    }

    /// jq 1.7.1's `builtins` that the jq 1.7 manual documents, less those that read the
    /// program's input stream, which a body filter has none of.
    const JQ_BUILTINS: &str = "
        now/0 localtime/0 gmtime/0 mktime/0 strflocaltime/1 strftime/1 strptime/1 stderr/0
        debug/0 halt_error/1 halt/0 env/0 error/0 max/0 min/0 sort/0 nan/0 infinite/0
        isnormal/0 isnan/0 isinfinite/0 type/0 utf8bytelength/0 length/0 contains/1 has/1
        delpaths/1 getpath/1 setpath/2 implode/0 explode/0 split/1 rtrimstr/1 ltrimstr/1
        endswith/1 startswith/1 keys_unsorted/0 keys/0 tostring/0 tonumber/0 fromjson/0
        tojson/0 modf/0 frexp/0 ldexp/2 trunc/0 significand/0 scalbln/2 scalb/2 round/0 rint/0
        nexttoward/2 nextafter/2 nearbyint/0 logb/0 log1p/0 lgamma/0 gamma/0 fmod/2 fmin/2
        fmax/2 fma/3 fdim/2 fabs/0 expm1/0 exp10/0 erfc/0 erf/0 drem/2 copysign/2 ceil/0 yn/2
        jn/2 y1/0 y0/0 tgamma/0 tanh/0 tan/0 sqrt/0 sinh/0 sin/0 remainder/2 pow/2 log2/0
        log10/0 log/0 j1/0 j0/0 hypot/2 floor/0 exp2/0 exp/0 cosh/0 cos/0 cbrt/0 atanh/0
        atan2/2 atan/0 asinh/0 asin/0 acosh/0 acos/0 empty/0 not/0 path/1 range/2 halt_error/0
        error/1 map/1 select/1 sort_by/1 group_by/1 unique/0 unique_by/1 max_by/1 min_by/1
        add/0 del/1 abs/0 map_values/1 recurse/1 recurse/2 recurse/0 to_entries/0
        from_entries/0 with_entries/1 reverse/0 indices/1 index/1 rindex/1 paths/0 paths/1
        isfinite/0 arrays/0 objects/0 iterables/0 booleans/0 numbers/0 normals/0 finites/0
        strings/0 nulls/0 values/0 scalars/0 join/1 flatten/1 flatten/0 range/1
        fromdateiso8601/0 todateiso8601/0 fromdate/0 todate/0 match/2 match/1 test/2 test/1
        capture/2 capture/1 scan/2 scan/1 splits/2 splits/1 split/2 sub/3 sub/2 gsub/3 gsub/2
        while/2 until/2 limit/2 range/3 first/1 isempty/1 all/2 any/2 all/1 any/1 all/0 any/0
        last/1 nth/2 first/0 last/0 nth/1 combinations/0 combinations/1 transpose/0 in/1
        inside/1 repeat/1 ascii_downcase/0 ascii_upcase/0 truncate_stream/1 fromstream/1
        tostream/0 bsearch/1 walk/1 pick/1 debug/1 INDEX/2 INDEX/1 JOIN/2 JOIN/3 JOIN/4 IN/1
        IN/2 pow10/0
    ";

    #[test]
    fn every_jq_builtin_is_defined() {
        let undefined: Vec<&str> = JQ_BUILTINS
            .split_whitespace()
            .filter(|builtin| {
                let (name, arity) = builtin.split_once('/').unwrap();
                let arity: usize = arity.parse().unwrap();
                let code = match arity {
                    0 => name.to_string(),
                    n => format!("{name}({})", vec!["."; n].join("; ")),
                };
                Jq::compile(&code).is_err()
            })
            .collect();
        assert!(undefined.is_empty(), "undefined: {undefined:?}");
    }

    #[test]
    fn every_jq_format_is_defined() {
        let formats = [
            "@text", "@json", "@html", "@uri", "@csv", "@tsv", "@sh", "@base64", "@base64d",
        ];
        let undefined: Vec<&str> = formats
            .into_iter()
            .filter(|format| Jq::compile(format).is_err())
            .collect();
        assert!(undefined.is_empty(), "undefined: {undefined:?}");
    }

    #[test]
    fn sql_style_and_stream_builtins_follow_jq() {
        let cases = [
            (
                r#".data.nodes[]?.nodes |= map(select(.data.componentId | IN("tpp_banner_loop", "tpp_guess_like") | not))"#,
                r#"{"data":{"nodes":[{"nodes":[{"data":{"componentId":"tpp_banner_loop"}},{"data":{"componentId":"keep"}}]}]}}"#,
                r#"{"data":{"nodes":[{"nodes":[{"data":{"componentId":"keep"}}]}]}}"#,
            ),
            ("[.[] | IN(2, 3)]", "[1,2,3]", "[false,true,true]"),
            ("IN(.[]; 5, 6)", "[1,6]", "true"),
            (
                r#"INDEX(.id)"#,
                r#"[{"id":1,"v":"a"},{"id":"x","v":"b"}]"#,
                r#"{"1":{"id":1,"v":"a"},"x":{"id":"x","v":"b"}}"#,
            ),
            (
                r#"[JOIN({"1":"one"}; .[]; tostring)]"#,
                "[1,2]",
                r#"[[1,"one"],[2,null]]"#,
            ),
            (
                "[tostream]",
                r#"{"a":[1]}"#,
                r#"[[["a",0],1],[["a",0]],[["a"]]]"#,
            ),
            (
                "fromstream(tostream)",
                r#"{"a":[1,{"b":2}]}"#,
                r#"{"a":[1,{"b":2}]}"#,
            ),
            (
                "[1 | truncate_stream([[0], 1], [[1, 0], 2], [[1, 0]], [[1]])]",
                "null",
                "[[[0],2],[[0]]]",
            ),
            (
                r#"@csv"#,
                r#"[1,"a\"b",null,true]"#,
                r#""1,\"a\"\"b\",,true""#,
            ),
            (r#"@tsv"#, r#"["a\tb","c\\d",1]"#, r#""a\\tb\tc\\\\d\t1""#),
        ];
        for (code, body, want) in cases {
            assert_eq!(rewrite(code, body), rewritten(want), "{code}");
        }
    }

    #[test]
    fn a_filter_runs_on_other_threads() {
        fn shared<T: Send + Sync>(_: &T) {}
        shared(&Jq::compile(".").unwrap());
    }

    #[test]
    fn check_matches_full_compile() {
        assert!(build(".").is_ok());
        let cases = [
            ".",
            ".a = 1 | del(.b) | map(select(IN(1, 2) | not))",
            "@csv",
            r#"@tsv "\(.a)""#,
            "def f($x; g): g | . + $x; f(1; .a)",
            "def map(f): f; map(.a)",
            "def rec: if . == 0 then empty else . - 1 | rec end; rec",
            "label $out | foreach .[] as $x (0; . + $x; if . > 5 then break $out else . end)",
            "reduce .[] as [$a, {b: $b}] (0; . + $a + $b)",
            "module {}; [] | .a? | try .b catch .c",
            r#"import "data" as $d; $d"#,
            ".a = ",
            ".a ]",
            "($) (",
            "nosuchfn",
            ".a | nosuchfn(1)",
            "map(1; 2)",
            "del(.; .)",
            "$missing",
            "break $missing",
            "foo::bar",
            r#"import "x" as x; ."#,
            r#"include "x"; ."#,
            "@nope",
            r#"@nope "\(1)""#,
            "reduce .[] as $x (0)",
            "foreach .[] as $x (0; .; .; .)",
            "nosuch1 | $undef + foo::bar + (break $lbl) + nosuch2(1; 2)",
        ];
        for code in cases {
            let checked = check(code).map_err(|err| err.to_string());
            let built = build(code).map(drop).map_err(|err| err.to_string());
            assert_eq!(checked, built, "{code}");
        }
    }

    #[test]
    fn depth_limit_matches_serde_json_covers_fromjson_and_runs_on_quarter_stack() {
        let max_accepted = MAX_PARSE_DEPTH - 1;
        let ok_arr = format!("{}0{}", "[".repeat(max_accepted), "]".repeat(max_accepted));
        let bad_arr = format!(
            "{}0{}",
            "[".repeat(MAX_PARSE_DEPTH),
            "]".repeat(MAX_PARSE_DEPTH)
        );
        let ok_obj = format!(
            "{}0{}",
            r#"{"a":"#.repeat(max_accepted),
            "}".repeat(max_accepted)
        );
        let bad_obj = format!(
            "{}0{}",
            r#"{"a":"#.repeat(MAX_PARSE_DEPTH),
            "}".repeat(MAX_PARSE_DEPTH)
        );
        // Confirm exact parity with `serde_json` default depth boundary (127 ok, 128 rejected).
        assert!(serde_json::from_str::<serde_json::Value>(&ok_arr).is_ok());
        assert!(serde_json::from_str::<serde_json::Value>(&bad_arr).is_err());

        // Run full max-depth outer parse AND `fromjson` parse on 1/4 of `JQ_THREAD_STACK_BYTES`.
        let handle = std::thread::Builder::new()
            .name("jq-quarter-stack".to_string())
            .stack_size(JQ_THREAD_STACK_BYTES / 4)
            .spawn(move || {
                let id = Jq::compile(".").unwrap();
                assert_eq!(id.run(&ok_arr), JqOutcome::Rewritten(ok_arr.clone()));
                assert_eq!(id.run(&bad_arr), JqOutcome::NotJson);
                assert_eq!(id.run(&ok_obj), JqOutcome::Rewritten(ok_obj.clone()));
                assert_eq!(id.run(&bad_obj), JqOutcome::NotJson);

                let one_mib = "[".repeat(1 << 20);
                let started = std::time::Instant::now();
                assert_eq!(id.run(&one_mib), JqOutcome::NotJson);
                assert!(started.elapsed() < std::time::Duration::from_secs(1));

                // Brackets inside quoted strings or `#` comments do not count toward nesting depth.
                let in_string = format!(r#"{{"s":"{}\\\"{}"}}"#, "[".repeat(300), "{".repeat(300));
                assert!(matches!(id.run(&in_string), JqOutcome::Rewritten(_)));
                let in_comment = format!("# {}\n{{\"ok\":1}}", "[".repeat(300));
                assert_eq!(
                    id.run(&in_comment),
                    JqOutcome::Rewritten(r#"{"ok":1}"#.to_string())
                );

                // Native `fromjson` enforces the same depth limit on strings derived from input.
                let from_json = Jq::compile("fromjson").unwrap();
                let ok_arr_json = serde_json::to_string(&ok_arr).unwrap();
                assert_eq!(
                    from_json.run(&ok_arr_json),
                    JqOutcome::Rewritten(ok_arr.clone())
                );
                let ok_obj_json = serde_json::to_string(&ok_obj).unwrap();
                assert_eq!(
                    from_json.run(&ok_obj_json),
                    JqOutcome::Rewritten(ok_obj.clone())
                );
                let bad_arr_json = serde_json::to_string(&bad_arr).unwrap();
                assert!(matches!(from_json.run(&bad_arr_json), JqOutcome::Failed(_)));
                let huge_nested = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
                let huge_json = serde_json::to_string(&huge_nested).unwrap();
                assert!(matches!(from_json.run(&huge_json), JqOutcome::Failed(_)));
            })
            .expect("spawn 1/4-stack jq test thread");
        handle.join().expect("1/4-stack jq test thread panicked");
    }

    #[test]
    fn bounded_formatter_matches_jaq_display_for_text_and_bstr() {
        let samples = vec![
            Val::TStr(Box::new(bytes::Bytes::from_static(
                b"hello \"world\" \\\x00\x08\x0c\t\n\r\x1f\x7f\xe4\xb8\xad",
            ))),
            Val::TStr(Box::new(bytes::Bytes::from_static(b"bad-\xff-utf8-\x80"))),
            Val::BStr(Box::new(bytes::Bytes::from_static(
                b"raw \"bytes\" \\\x00\x08\x0c\t\n\r\x1f\x7f\x80\xfe\xff",
            ))),
            Val::BStr(Box::new(bytes::Bytes::from_static(b"plain-ascii"))),
        ];
        for val in samples {
            let expected = val.to_string();
            let mut lease = WorkLease::for_test(1024);
            let mut out = BoundedText::new(0, 1024, &mut lease).unwrap();
            format_val_bounded(&mut out, &val).unwrap();
            assert_eq!(out.into_string(), expected, "mismatch for {val:?}");
        }

        // End-to-end filter producing `Val::BStr` via `tobytes` preserves `b"..."` format.
        let to_bytes = Jq::compile("tobytes").unwrap();
        assert_eq!(
            to_bytes.run(r#""hi\n\u007f""#),
            JqOutcome::Rewritten(r#"b"hi\n\x7f""#.to_string())
        );
    }

    #[test]
    fn bigint_output_and_error_branch_are_bounded_without_to_string() {
        // Exact formatting for positive and negative BigInts that fit within limit.
        let id = Jq::compile(".").unwrap();
        let big_pos = "1234567890123456789012345678901234567890";
        let mut lease = WorkLease::for_test(256);
        assert_eq!(
            id.run_bounded(big_pos, 64, &mut lease),
            JqOutcome::Rewritten(big_pos.to_string())
        );
        let big_neg = "-9876543210987654321098765432109876543210";
        assert_eq!(
            id.run_bounded(big_neg, 64, &mut lease),
            JqOutcome::Rewritten(big_neg.to_string())
        );
        assert_eq!(id.run_bounded(big_neg, 16, &mut lease), JqOutcome::Overflow);

        // Construct a ~5.2M-digit BigInt and assert both output and error paths reject fast
        // without allocating a multi-megabyte string via `BigInt::to_str_radix`.
        let huge_out =
            Jq::compile("reduce range(18) as $_ (100000000000000000000; . * .)").unwrap();
        let started = std::time::Instant::now();
        assert_eq!(
            huge_out.run_bounded("0", 64, &mut lease),
            JqOutcome::Overflow
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(2));

        let huge_err =
            Jq::compile("reduce range(18) as $_ (100000000000000000000; . * .) | error(.)")
                .unwrap();
        let started = std::time::Instant::now();
        assert!(matches!(
            huge_err.run_bounded("0", 64, &mut lease),
            JqOutcome::Failed(_)
        ));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn jaq_json_layout_matches_documented_derivation() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<Val>(), 16);
            assert_eq!(std::mem::size_of::<jaq_json::Map>(), 64);
        }
        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(std::mem::size_of::<Val>(), 16);
            assert_eq!(std::mem::size_of::<jaq_json::Map>(), 40);
        }
    }

    #[test]
    fn fromjson_stream_stops_on_first_error_and_stays_lazy_on_multi_value() {
        // Non-advancing invalid token `@` must terminate in exactly 1 iteration (never infinite).
        let invalid: Vec<_> = parse_fromjson_stream(bytes::Bytes::from_static(b"@"))
            .take(8)
            .collect();
        assert_eq!(invalid.len(), 1);
        assert!(invalid[0].is_err());

        // Valid prefix followed by invalid token stops after yielding the first error.
        let mixed: Vec<_> = parse_fromjson_stream(bytes::Bytes::from_static(b"1 @"))
            .take(8)
            .collect();
        assert_eq!(mixed.len(), 2);
        assert!(mixed[0].is_ok());
        assert!(mixed[1].is_err());

        // Multi-value stream yields all values lazily and `Jq::run` returns only the first output.
        let multi: Vec<_> = parse_fromjson_stream(bytes::Bytes::from_static(b"1 2 3"))
            .take(8)
            .collect();
        assert_eq!(multi.len(), 3);
        assert!(multi.iter().all(Result::is_ok));

        let from_json = Jq::compile("fromjson").unwrap();
        assert!(matches!(from_json.run(r#""@""#), JqOutcome::Failed(_)));
        FROMJSON_PARSER_PULLS.with(|c| c.set(0));
        assert_eq!(
            from_json.run(r#""1 2 3 4 5""#),
            JqOutcome::Rewritten("1".to_string())
        );
        assert_eq!(
            FROMJSON_PARSER_PULLS.with(|c| c.get()),
            1,
            "first-item fromjson must pull only 1 parser item lazily (no eager collect)"
        );
        assert_eq!(
            from_json.run(r#""1 @""#),
            JqOutcome::Rewritten("1".to_string())
        );
        let collect_all = Jq::compile("[fromjson]").unwrap();
        assert_eq!(
            collect_all.run(r#""1 2 3""#),
            JqOutcome::Rewritten("[1,2,3]".to_string())
        );
    }
}
