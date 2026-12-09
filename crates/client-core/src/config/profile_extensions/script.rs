//! Evaluate explicitly selected profile scripts in an isolated JavaScript context.

use super::{BUILTIN_TARGETS, check_group_cycles, named_positions, rule_target, sequence};
use crate::config::{PROFILE_LIMIT, Store, read_config_text};
use anyhow::{Context as _, Result, anyhow, ensure};
use reqwest::Url;
use rquickjs::{Context, Function, Runtime, Value as JsValue, context::intrinsic};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub const MAX_SCRIPT_BYTES: usize = 1024 * 1024;
const MAX_HEAP_BYTES: usize = 32 * 1024 * 1024;
const MAX_STACK_BYTES: usize = 512 * 1024;
pub const SCRIPT_EXECUTION_TIME: Duration = Duration::from_millis(100);
const MAX_ORIGIN_BYTES: usize = 8 * 1024;
const MAX_DRAFT_BYTES: usize = 6 * (MAX_SCRIPT_BYTES + MAX_ORIGIN_BYTES) + 1024;
pub(super) const EDITABLE_FIELDS: [&str; 3] = ["proxies", "proxy-groups", "rules"];

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct ScriptDraft {
    pub id: Uuid,
    pub source: String,
    #[serde(
        default,
        serialize_with = "serialize_origin",
        deserialize_with = "deserialize_origin"
    )]
    pub origin: Option<Url>,
    pub content_sha256: String,
}

impl std::fmt::Debug for ScriptDraft {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScriptDraft")
            .field("id", &self.id)
            .field("content_sha256", &self.content_sha256)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ScriptApproval {
    pub script_id: Uuid,
    pub content_sha256: String,
}

fn serialize_origin<S: serde::Serializer>(
    origin: &Option<Url>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    origin.as_ref().map(Url::as_str).serialize(serializer)
}

fn deserialize_origin<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Url>, D::Error> {
    Option::<String>::deserialize(deserializer)?
        .as_deref()
        .map(Url::parse)
        .transpose()
        .map_err(serde::de::Error::custom)
}

fn check_source(source: &str) -> Result<()> {
    ensure!(source.len() <= MAX_SCRIPT_BYTES, "订阅脚本超过 1 MiB 限制");
    Ok(())
}

impl ScriptDraft {
    fn validate(&self) -> Result<()> {
        check_source(&self.source)?;
        if let Some(url) = &self.origin {
            ensure!(
                url.as_str().len() <= MAX_ORIGIN_BYTES
                    && url.scheme() == "https"
                    && url.has_host()
                    && url.username().is_empty()
                    && url.password().is_none(),
                "订阅脚本来源需要不含登录凭据的 HTTPS 地址"
            );
        }
        ensure!(
            crate::file_hash::hex(Sha256::digest(self.source.as_bytes())) == self.content_sha256,
            "订阅脚本内容校验失败"
        );
        Ok(())
    }
}

impl ScriptApproval {
    pub(super) fn snapshot_name(&self) -> Result<String> {
        ensure!(
            self.content_sha256.len() == 64
                && self
                    .content_sha256
                    .bytes()
                    .all(|byte| { byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) }),
            "订阅脚本审批摘要无效"
        );
        Ok(format!("{}-{}.json", self.script_id, self.content_sha256))
    }
}

impl Store {
    fn script_directory(&self) -> Result<PathBuf> {
        let directory = self.root.canonicalize()?.join("profile-scripts");
        match fs::symlink_metadata(&directory) {
            Ok(metadata) => ensure!(
                metadata.is_dir() && directory.canonicalize()? == directory,
                "无效订阅脚本保存目录"
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(directory)
    }

    /// Save a version for review without changing any profile's approval.
    pub fn save_script_draft(&self, draft: &ScriptDraft) -> Result<()> {
        draft.validate()?;
        let approval = ScriptApproval {
            script_id: draft.id,
            content_sha256: draft.content_sha256.clone(),
        };
        let directory = self.script_directory()?;
        fs::create_dir_all(&directory)?;
        let destination = self.script_directory()?.join(approval.snapshot_name()?);
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer(&mut file, draft)?;
        file.as_file().sync_all()?;
        match file.persist_noclobber(&destination) {
            Ok(_) => Ok(()),
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                self.read_approved_script(&approval).map(drop)
            }
            Err(error) => Err(error.error.into()),
        }
    }

    /// The profile's approval is the ID and exact SHA-256 of its selected source.
    pub fn read_approved_script(&self, approval: &ScriptApproval) -> Result<String> {
        let name = approval.snapshot_name()?;
        let directory = self.script_directory()?;
        let path = directory.join(name);
        ensure!(
            fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_file())
                && path.canonicalize()?.parent() == Some(directory.as_path()),
            "无法读取已批准的订阅脚本"
        );
        let raw = read_config_text(&path, MAX_DRAFT_BYTES)
            .map_err(|_| anyhow!("无法读取已批准的订阅脚本"))?;
        let draft: ScriptDraft =
            serde_json::from_str(&raw).map_err(|_| anyhow!("订阅脚本快照格式无效"))?;
        draft.validate()?;
        ensure!(
            draft.id == approval.script_id && draft.content_sha256 == approval.content_sha256,
            "订阅脚本内容与审批不一致"
        );
        Ok(draft.source)
    }
}

/// Return an owned candidate from inside a disposable worker process.
/// The interpreter interrupt is cooperative. Native configuration preflight runs after
/// the remaining profile, override, and host layers are applied.
pub fn evaluate(script: &str, input: &Value) -> Result<Value> {
    check_source(script)?;
    let json = encode_script_config(input)?;

    // Give the VM's native stack budget room even when the caller uses a small stack.
    let output = thread::scope(|scope| {
        thread::Builder::new()
            .stack_size(4 * MAX_STACK_BYTES)
            .spawn_scoped(scope, || run(script, json))
            .context("无法启动订阅脚本")?
            .join()
            .map_err(|_| anyhow!("订阅脚本执行失败"))?
    })?;
    match output {
        Some(candidate) => validate_candidate(input, candidate),
        None => Ok(input.clone()),
    }
}

/// Encode a script input or candidate for the evaluator or its process transport.
pub fn encode_script_config(value: &Value) -> Result<Vec<u8>> {
    ensure!(value.is_object(), "订阅脚本需要配置对象");
    check_json_limits(value, 0, "配置")?;
    let mut json = ProfileJson(Vec::new());
    serde_json::to_writer(&mut json, value).map_err(|_| anyhow!("订阅脚本的配置超过大小限制"))?;
    Ok(json.0)
}

fn parse_script_output(bytes: &[u8]) -> Result<Value> {
    ensure!(
        bytes.len() <= PROFILE_LIMIT,
        "订阅脚本的输出超过配置大小限制"
    );
    let value =
        serde_json::from_slice(bytes).map_err(|_| anyhow!("订阅脚本返回了无法转换成 JSON 的值"))?;
    check_json_limits(&value, 0, "输出")?;
    Ok(value)
}

struct ProfileJson(Vec<u8>);

impl Write for ProfileJson {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > PROFILE_LIMIT - self.0.len() {
            return Err(io::Error::other("profile JSON is too large"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn check_json_limits(value: &Value, depth: usize, kind: &str) -> Result<()> {
    ensure!(depth < 128, "订阅脚本的{kind}嵌套过深");
    match value {
        Value::Object(fields) => {
            for value in fields.values() {
                check_json_limits(value, depth + 1, kind)?;
            }
        }
        Value::Array(values) => {
            for value in values {
                check_json_limits(value, depth + 1, kind)?;
            }
        }
        Value::Number(number) => {
            let number = number
                .as_f64()
                .with_context(|| format!("订阅脚本的{kind}数值无效"))?;
            ensure!(
                number.is_finite()
                    && (number.fract() != 0.0 || number.abs() <= 9_007_199_254_740_991.0),
                "订阅脚本的{kind}包含 JavaScript 无法精确表示的整数"
            );
        }
        _ => {}
    }
    Ok(())
}

fn run(script: &str, input: Vec<u8>) -> Result<Option<Value>> {
    let runtime = Runtime::new().map_err(|_| anyhow!("无法初始化订阅脚本运行环境"))?;
    runtime.set_memory_limit(MAX_HEAP_BYTES);
    runtime.set_max_stack_size(MAX_STACK_BYTES);
    let context = Context::custom::<(
        intrinsic::Eval,
        intrinsic::RegExpCompiler,
        intrinsic::RegExp,
        intrinsic::Json,
        intrinsic::MapSet,
        intrinsic::Promise,
    )>(&runtime)
    .map_err(|_| anyhow!("无法初始化订阅脚本运行环境"))?;
    let deadline = Instant::now() + SCRIPT_EXECUTION_TIME;
    runtime.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));

    let result = context.with(|ctx| {
        let replacer: Function = ctx
            .eval(SETUP)
            .map_err(|_| anyhow!("无法初始化订阅脚本运行环境"))?;
        let config = ctx
            .json_parse(input)
            .map_err(|_| anyhow!("无法读取订阅脚本的输入配置"))?;
        ctx.eval::<(), _>(script)
            .map_err(|_| anyhow!("订阅脚本无法加载"))?;
        let main: Option<Function> = ctx
            .eval("typeof main === 'function' ? main : undefined")
            .map_err(|_| anyhow!("无法读取订阅脚本的入口"))?;
        let main = main.context("订阅脚本缺少 main(config) 入口")?;
        let result: JsValue = main
            .call((config,))
            .map_err(|_| anyhow!("订阅脚本执行失败"))?;
        let result = match result.as_promise() {
            Some(promise) => promise.finish().map_err(|error| match error {
                rquickjs::Error::WouldBlock => anyhow!("订阅脚本返回的 Promise 未完成"),
                _ => anyhow!("订阅脚本返回的 Promise 执行失败"),
            })?,
            None => result,
        };
        if result.is_null() || result.is_undefined() {
            return Ok(None);
        }
        let output = ctx
            .json_stringify_replacer(result, replacer)
            .ok()
            .flatten()
            .context("订阅脚本返回了无法转换成 JSON 的值")?;
        let output = output
            .to_cstring()
            .map_err(|_| anyhow!("订阅脚本返回了无法转换成 JSON 的值"))?;
        parse_script_output(output.as_bytes()).map(Some)
    });
    ensure!(Instant::now() < deadline, "订阅脚本超过 100 ms 执行限制");
    result
}

const SETUP: &str = r#"
    (() => {
        const quiet = () => {};
        globalThis.console = Object.freeze({
            debug: quiet, log: quiet, info: quiet, warn: quiet, error: quiet
        });
        const { isArray } = Array;
        const { isRawJSON } = JSON;
        const { getPrototypeOf, prototype } = Object;
        const { isFinite, isInteger, isSafeInteger } = Number;
        const invalid = new TypeError();
        return (_, value) => {
            switch (typeof value) {
                case 'boolean':
                case 'string':
                    return value;
                case 'number':
                    if (isFinite(value) && (!isInteger(value) || isSafeInteger(value))) return value;
                    break;
                case 'object':
                    if (value === null || isArray(value)) return value;
                    if (isRawJSON(value)) break;
                    const parent = getPrototypeOf(value);
                    if (parent === null || parent === prototype) return value;
                    break;
            }
            throw invalid;
        };
    })()
"#;

pub(super) fn validate_candidate(input: &Value, mut candidate: Value) -> Result<Value> {
    let original = input.as_object().expect("validated input object");
    let output = candidate
        .as_object_mut()
        .context("订阅脚本必须返回配置对象")?;
    for (key, before) in original {
        if let Some(after) = output.get_mut(key)
            && same_json_value(before, after)
        {
            if before != after {
                *after = before.clone();
            }
            continue;
        }
        ensure!(
            EDITABLE_FIELDS.contains(&key.as_str()),
            "订阅脚本不能更改应用管理的配置字段"
        );
    }
    ensure!(
        output
            .keys()
            .all(|key| original.contains_key(key) || EDITABLE_FIELDS.contains(&key.as_str())),
        "订阅脚本不能更改应用管理的配置字段"
    );

    let mut nodes = yaml_serde::Mapping::new();
    for key in EDITABLE_FIELDS {
        let Some(value) = output.get(key) else {
            continue;
        };
        if original.get(key) != Some(value) {
            ensure!(value.is_array(), "{key} 必须是列表");
        }
        nodes.insert(
            key.into(),
            yaml_serde::to_value(value).map_err(|_| anyhow!("订阅脚本的候选配置格式无效"))?,
        );
    }
    let proxies = sequence(nodes.get("proxies"), "proxies")?;
    let groups = sequence(nodes.get("proxy-groups"), "proxy-groups")?;
    let proxies = named_positions(proxies, "proxies")?;
    let group_positions = named_positions(groups, "proxy-groups")?;
    ensure!(
        !proxies
            .keys()
            .any(|name| group_positions.contains_key(name)),
        "proxies 和 proxy-groups 的名称重复"
    );
    let before: BTreeMap<_, _> = ["proxies", "proxy-groups"]
        .into_iter()
        .flat_map(|field| json_list(original.get(field)))
        .filter_map(|entry| entry["name"].as_str().map(|name| (name, entry)))
        .collect();
    let target_resolves = |name: &str, previously_referenced: bool| {
        proxies.contains_key(name)
            || group_positions.contains_key(name)
            || name.eq_ignore_ascii_case("GLOBAL")
            || BUILTIN_TARGETS.iter().any(|target| target.eq_ignore_ascii_case(name))
            // A preexisting provider-backed name can be absent from the static nodes.
            || (previously_referenced && !before.contains_key(name))
    };
    let proxy_providers = original.get("proxy-providers").and_then(Value::as_object);
    for (index, group) in groups.iter().enumerate() {
        let previous_group = group["name"].as_str().and_then(|name| before.get(name));
        for field in ["proxies", "use"] {
            let path = format!("proxy-groups[{}].{field}", index + 1);
            let previous: BTreeSet<_> =
                json_list(previous_group.and_then(|group| group.get(field)))
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
            for member in sequence(group.get(field), &path)? {
                let member = member
                    .as_str()
                    .with_context(|| format!("{path} 的成员必须是名称"))?;
                let had_reference = previous.contains(member);
                let resolved = if field == "proxies" {
                    target_resolves(member, had_reference)
                        || crate::config::is_wildcard_pattern(member)
                } else {
                    had_reference
                        || proxy_providers.is_some_and(|providers| providers.contains_key(member))
                };
                ensure!(resolved, "{path} 引用的策略或节点提供者不存在");
            }
        }
    }
    for (index, proxy) in sequence(nodes.get("proxies"), "proxies")?
        .iter()
        .enumerate()
    {
        let Some(dialer) = proxy.get("dialer-proxy").filter(|value| !value.is_null()) else {
            continue;
        };
        let path = format!("proxies[{}].dialer-proxy", index + 1);
        let dialer = dialer
            .as_str()
            .with_context(|| format!("{path} 必须是策略名称"))?
            .trim();
        let previous = proxy["name"]
            .as_str()
            .and_then(|name| before.get(name))
            .and_then(|proxy| proxy["dialer-proxy"].as_str())
            .map(str::trim);
        ensure!(
            dialer.is_empty() || target_resolves(dialer, previous == Some(dialer)),
            "{path} 引用的策略不存在"
        );
    }
    check_group_cycles(&nodes)?;
    let previous_targets: BTreeSet<_> = json_list(original.get("rules"))
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|rule| rule_target(rule).ok().flatten())
        .collect();
    for (index, rule) in sequence(nodes.get("rules"), "rules")?.iter().enumerate() {
        let rule = rule
            .as_str()
            .with_context(|| format!("rules[{}] 必须是规则文本", index + 1))?;
        if let Ok(Some(target)) = rule_target(rule) {
            ensure!(
                target_resolves(target, previous_targets.contains(target)),
                "rules[{}] 引用的策略不存在",
                index + 1
            );
        }
    }
    Ok(candidate)
}

fn json_list(value: Option<&Value>) -> &[Value] {
    value
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

// JSON has one number type, while serde_json retains Rust's integer/float distinction.
fn same_json_value(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(left), Value::Number(right)) => left.as_f64() == right.as_f64(),
        (Value::Array(left), Value::Array(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right)
                    .all(|(left, right)| same_json_value(left, right))
        }
        (Value::Object(left), Value::Object(right)) => {
            left.len() == right.len()
                && left.iter().all(|(key, value)| {
                    right
                        .get(key)
                        .is_some_and(|other| same_json_value(value, other))
                })
        }
        _ => left == right,
    }
}
#[cfg(test)]
mod tests {
    use super::{MAX_SCRIPT_BYTES, evaluate, parse_script_output};
    use serde_json::{Value, json};

    fn profile() -> Value {
        json!({
            "proxies": [{"name": "first"}, {"name": "second"}],
            "proxy-groups": [{"name": "pick", "type": "select", "proxies": ["first"]}],
            "rules": ["MATCH,pick"],
            "mixed-port": 7890,
            "secret": "fixture-controller-credential"
        })
    }

    #[test]
    fn profile_script_returns_owned_config_with_no_host_capabilities() {
        let input = profile();
        let candidate = evaluate(
            "function main(c) {
                for (const name of ['fetch', 'require', 'process', 'std', 'os', 'setTimeout',
                    'Atomics', 'SharedArrayBuffer', 'XMLHttpRequest']) {
                    if (typeof globalThis[name] !== 'undefined') throw Error(name);
                }
                console.log(c.secret);
                c.proxies = c.proxies.slice(0, 1);
                return c;
            }",
            &input,
        )
        .unwrap();
        assert_eq!(candidate["proxies"], json!([{"name": "first"}]));
        assert_eq!(input["proxies"].as_array().unwrap().len(), 2);
        assert_eq!(candidate["secret"], input["secret"]);
        for script in [
            "function main(c) { c.rules = []; }",
            "const main = () => null;",
        ] {
            assert_eq!(evaluate(script, &input).unwrap(), input);
        }
        assert!(evaluate("function main(c) { return import('std'); }", &input).is_err());
    }

    #[test]
    fn invalid_scripts_do_not_return_or_leak_config() {
        let input = profile();
        for script in [
            "const no_entry = 2;",
            "function main(c) { throw c.secret; }",
            "function main(c) { c.proxies[0].cycle = c; return c; }",
            "function main(c) { c.proxies[0].value = undefined; return c; }",
            "function main(c) { c.proxies[0].value = NaN; return c; }",
            "function main(c) { c.proxies[0].value = new Map(); return c; }",
            "function main(c) { c.proxies[0].value = () => null; return c; }",
            "function main(c) { delete c.proxies[0]; return c; }",
            "function main(c) { return 'not an object'; }",
            "function main(c) { return []; }",
        ] {
            let error = evaluate(script, &input).unwrap_err();
            assert!(!format!("{error:#}").contains("fixture-controller-credential"));
        }
    }

    #[test]
    fn app_managed_fields_and_invalid_candidate_shapes_are_rejected() {
        let input = profile();
        for script in [
            "function main(c) { c['mixed-port'] = 9000; return c; }",
            "function main(c) { delete c.secret; return c; }",
            "function main(c) { c.tun = {enable: true}; return c; }",
            "function main(c) { c['proxy-providers'] = {external: {type:'file', path:'/etc/data'}}; return c; }",
            "function main(c) { c.proxies = {}; return c; }",
            "function main(c) { c.proxies.push(c.proxies[0]); return c; }",
            "function main(c) { c.rules = [3]; return c; }",
            "function main(c) { c.proxies.shift(); return c; }",
            "function main(c) { c['proxy-groups'] = []; return c; }",
            "function main(c) { c['proxy-groups'][0].proxies = 'first'; return c; }",
        ] {
            assert!(evaluate(script, &input).is_err(), "{script}");
        }
        assert!(evaluate("function main(c) { return c; }", &json!(null)).is_err());
    }

    #[test]
    fn raw_json_wrappers_are_not_profile_values() {
        let input = profile();
        for source in [
            "function main(c) { c.proxies[0].extra = JSON.rawJSON('7'); return c; }",
            "function main(c) { c.proxies[0].extra = JSON.rawJSON('9007199254740993'); return c; }",
        ] {
            assert!(evaluate(source, &input).is_err());
        }
    }

    #[test]
    fn parsed_script_output_still_has_numeric_and_nesting_limits() {
        assert!(parse_script_output(br#"{"number":9007199254740991}"#).is_ok());
        assert!(parse_script_output(br#"{"number":9007199254740993}"#).is_err());
        let nested = format!(r#"{{"number":{}0{}}}"#, "[".repeat(128), "]".repeat(128));
        assert!(parse_script_output(nested.as_bytes()).is_err());
    }

    #[test]
    fn new_policy_references_must_resolve() {
        let mut input = profile();
        input["proxy-providers"] = json!({"fixture-provider": {"type": "http"}});
        input["proxy-groups"][0]["proxies"] = json!(["first", "provider-member"]);
        input["rules"] = json!(["DOMAIN,old.example.test,provider-member", "MATCH,pick"]);
        assert!(
            evaluate(
                "function main(c) {
                    c.rules.unshift('DOMAIN,new.example.test,DIRECT');
                    c['proxy-groups'][0].use = ['fixture-provider'];
                    return c;
                }",
                &input,
            )
            .is_ok()
        );

        let faults: Vec<_> = [
            "function main(c) { c.rules = ['MATCH,unresolved']; return c; }",
            "function main(c) { c['proxy-groups'][0].proxies.push('unresolved'); return c; }",
            "function main(c) { c.proxies[0]['dialer-proxy'] = 'unresolved'; return c; }",
            "function main(c) { c['proxy-groups'][0].use = ['unresolved']; return c; }",
        ]
        .into_iter()
        .filter(|script| evaluate(script, &input).is_ok())
        .collect();
        assert!(
            faults.is_empty(),
            "Accepted unresolved references: {faults:?}"
        );
    }

    #[test]
    fn execution_and_serialization_both_use_the_interrupt_deadline() {
        let input = profile();
        for script in [
            "for (;;) {}",
            "function main() { while (true) {} }",
            "function main(c) { return Promise.resolve(c).then(() => { while (true) {} }); }",
            "function main(c) { Object.defineProperty(c, 'rules', {
                enumerable: true, get() { while (true) {} }
            }); return c; }",
        ] {
            let error = evaluate(script, &input).unwrap_err();
            assert!(error.to_string().contains("100 ms"), "{error:#}");
        }
    }

    #[test]
    fn source_heap_and_stack_limits_are_enforced() {
        let input = profile();
        let valid = "function main(c) { return c; }";
        let mut full = valid.to_owned();
        full.extend(std::iter::repeat_n(' ', MAX_SCRIPT_BYTES - valid.len()));
        assert_eq!(evaluate(&full, &input).unwrap(), input);
        assert!(evaluate(&(full + " "), &input).is_err());
        assert!(
            evaluate(
                "function main(c) {
                const retained = 'a'.repeat(33 * 1024 * 1024);
                c.proxies[0].limit = retained.length; return c;
            }",
                &input,
            )
            .is_err()
        );
        assert!(
            evaluate(
                "function main(c) { function go(n) { return go(n + 1) + n; } go(0); return c; }",
                &input,
            )
            .is_err()
        );
    }

    #[test]
    fn promises_must_settle_without_external_work() {
        let input = profile();
        assert_eq!(
            evaluate(
                "async function main(c) { await Promise.resolve(); return c; }",
                &input
            )
            .unwrap(),
            input
        );
        assert!(evaluate("function main() { return new Promise(() => {}); }", &input).is_err());
        let error = evaluate("async function main(c) { throw c.secret; }", &input).unwrap_err();
        assert!(!format!("{error:#}").contains("fixture-controller-credential"));
    }

    #[test]
    fn scripts_may_emit_auto_groups_with_wildcard_members() {
        let input = profile();
        let output = evaluate(
            "function main(c) { c['proxy-groups'].push({name: 'Auto', type: 'auto', proxies: ['f*']}); return c; }",
            &input,
        )
        .unwrap();
        assert_eq!(output["proxy-groups"][1]["type"], "auto");
        assert_eq!(output["proxy-groups"][1]["proxies"], json!(["f*"]));
    }
}
