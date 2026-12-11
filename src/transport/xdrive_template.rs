//! `xdrive` 的 `service: "template"` 后端：把每次 put/get/delete/list 变成一次
//! 可按模板替换变量的 REST 调用（官方 `transport/internet/xdrive/template.go`）。
//!
//! 变量：`{folder}`、`{secret0}`…`{secretN}`（来自 `secrets`）、`{name}`（put/get/delete）、
//! `{prefix}`（list）、`{data}`（put 的 body 模板，base64）、`{token}`（oauth2）。
//! `auth.type` 支持 `none`/`static`/`oauth2`/`basic`；`hrefPath` 让操作变成两步
//! （先拿 JSON 里的 URL，再对该 URL 发第二步，第二步不走认证也不带自定义头）。
//!
//! 这里刻意只做“够用”的并发控制：官方按 `concurrency` 限流（默认 64，上限 256），
//! rxray 用同一信号量语义，但作用在阻塞调用之外。

use crate::util::lockok::LockOk;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use regex::Regex;

/// 官方 `driveMaxAttempts` / `driveInitialBackoff` / `driveMaxBackoff`。
const MAX_ATTEMPTS: usize = 8;
const INITIAL_BACKOFF: Duration = Duration::from_millis(200);
const MAX_BACKOFF: Duration = Duration::from_secs(8);
const DEFAULT_CONCURRENCY: usize = 64;
const MAX_CONCURRENCY: usize = 256;

#[derive(Clone, Debug, Default)]
struct Op {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: String,
    names_regex: String,
    href_path: String,
    href_method: String,
}

#[derive(Clone, Debug, Default)]
struct Auth {
    kind: String,
    header: Vec<(String, String)>,
    username: String,
    password: String,
    token_url: String,
    form: Vec<(String, String)>,
    token_path: String,
    expiry_path: String,
}

#[derive(Clone, Debug, Default)]
struct Template {
    flatten: bool,
    concurrency: usize,
    auth: Auth,
    put: Op,
    get: Op,
    delete: Op,
    list: Op,
    retry_status: Vec<u16>,
    retry_rate_reason: String,
}

fn str_of(v: &serde_json::Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

fn map_of(v: &serde_json::Value, key: &str) -> Vec<(String, String)> {
    match v.get(key).and_then(|x| x.as_object()) {
        Some(m) => m
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
            .collect(),
        None => Vec::new(),
    }
}

fn op_of(v: Option<&serde_json::Value>) -> Op {
    let Some(v) = v else {
        return Op::default();
    };
    Op {
        method: str_of(v, "method"),
        url: str_of(v, "url"),
        headers: map_of(v, "headers"),
        body: str_of(v, "body"),
        names_regex: str_of(v, "namesRegex"),
        href_path: str_of(v, "hrefPath"),
        href_method: str_of(v, "hrefMethod"),
    }
}

impl Template {
    /// 官方 `newTemplateStorage` 的解析与校验；错误文案逐字对齐。
    fn parse(value: &serde_json::Value) -> Result<(Self, Regex), String> {
        if !value.is_object() {
            return Err("invalid template > json: cannot unmarshal non-object".into());
        }
        let auth_v = value.get("auth");
        let auth = Auth {
            kind: auth_v.map(|a| str_of(a, "type")).unwrap_or_default(),
            header: auth_v.map(|a| map_of(a, "header")).unwrap_or_default(),
            username: auth_v.map(|a| str_of(a, "username")).unwrap_or_default(),
            password: auth_v.map(|a| str_of(a, "password")).unwrap_or_default(),
            token_url: auth_v.map(|a| str_of(a, "tokenUrl")).unwrap_or_default(),
            form: auth_v.map(|a| map_of(a, "form")).unwrap_or_default(),
            token_path: auth_v.map(|a| str_of(a, "tokenPath")).unwrap_or_default(),
            expiry_path: auth_v.map(|a| str_of(a, "expiryPath")).unwrap_or_default(),
        };
        let tmpl = Template {
            flatten: value
                .get("flatten")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            concurrency: value
                .get("concurrency")
                .and_then(|x| x.as_u64())
                .unwrap_or(0) as usize,
            auth,
            put: op_of(value.get("put")),
            get: op_of(value.get("get")),
            delete: op_of(value.get("delete")),
            list: op_of(value.get("list")),
            retry_status: value
                .get("retry")
                .and_then(|r| r.get("status"))
                .and_then(|s| s.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_u64())
                        .map(|x| x as u16)
                        .collect()
                })
                .unwrap_or_default(),
            retry_rate_reason: value
                .get("retry")
                .map(|r| str_of(r, "rateReason"))
                .unwrap_or_default(),
        };
        if tmpl.put.url.is_empty()
            || tmpl.get.url.is_empty()
            || tmpl.list.url.is_empty()
            || tmpl.delete.url.is_empty()
        {
            return Err("template needs put, get, list and delete operations".into());
        }
        if tmpl.list.names_regex.is_empty() {
            return Err("template list needs a namesRegex".into());
        }
        let re = Regex::new(&tmpl.list.names_regex).map_err(|e| format!("bad namesRegex > {e}"))?;
        if re.captures_len() < 2 {
            return Err("namesRegex needs one capture group".into());
        }
        Ok((tmpl, re))
    }
}

/// 一条模板存储（一个 xdrive 会话共享同一份 token 缓存）。
pub(crate) struct TemplateStorage {
    tmpl: Template,
    names: Regex,
    folder: String,
    secrets: Vec<String>,
    token: Mutex<(String, Option<Instant>)>,
}

impl std::fmt::Debug for TemplateStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TemplateStorage")
            .field("folder", &self.folder)
            .finish()
    }
}

fn subst(tmpl: &str, vars: &[(String, String)]) -> String {
    if tmpl.is_empty() || !tmpl.contains('{') {
        return tmpl.to_string();
    }
    let mut out = tmpl.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("{{{k}}}"), v);
    }
    out
}

/// 官方 `jsonWalk`：按 `.` 分段走对象。
fn json_walk<'a>(root: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    let mut node = root;
    for key in path.split('.') {
        node = node.get(key)?;
    }
    Some(node)
}

fn json_string(payload: &[u8], path: &str) -> String {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return String::new();
    };
    json_walk(&v, path)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

fn json_number(payload: &[u8], path: &str) -> i64 {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return 0;
    };
    json_walk(&v, path)
        .and_then(|x| x.as_f64())
        .map(|f| f as i64)
        .unwrap_or(0)
}

fn jitter(backoff: Duration) -> Duration {
    let half = backoff / 2;
    if half.is_zero() {
        return backoff;
    }
    // 官方用 `dice.RollInt63n`；这里取纳秒低位，分布不重要，只要落在 [half, backoff)。
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    half + Duration::from_nanos(nanos % half.as_nanos().max(1) as u64)
}

impl TemplateStorage {
    pub(crate) fn build(
        value: &serde_json::Value,
        folder: &str,
        secrets: &[String],
    ) -> Result<Self, String> {
        let (tmpl, names) = Template::parse(value)?;
        Ok(Self {
            tmpl,
            names,
            folder: folder.to_string(),
            secrets: secrets.to_vec(),
            token: Mutex::new((String::new(), None)),
        })
    }

    fn base_vars(&self) -> Vec<(String, String)> {
        let mut vars = vec![("folder".to_string(), self.folder.clone())];
        for (i, s) in self.secrets.iter().enumerate() {
            vars.push((format!("secret{i}"), s.clone()));
        }
        vars
    }

    fn stored_name(&self, name: &str) -> String {
        if self.tmpl.flatten {
            name.replace('/', "~")
        } else {
            name.to_string()
        }
    }

    fn retryable(&self, status: u16, payload: &[u8]) -> bool {
        if self.tmpl.retry_status.contains(&status) {
            return true;
        }
        if status == 403 && !self.tmpl.retry_rate_reason.is_empty() {
            return !json_string(payload, &self.tmpl.retry_rate_reason).is_empty();
        }
        false
    }

    fn access_token(&self) -> Result<String, String> {
        let mut guard = self.token.lock_ok();
        if !guard.0.is_empty() {
            if let Some(exp) = guard.1 {
                if Instant::now() < exp {
                    return Ok(guard.0.clone());
                }
            }
        }
        let vars = self.base_vars();
        let values = self
            .tmpl
            .auth
            .form
            .iter()
            .map(|(k, v)| format!("{k}={}", subst(v, &vars)))
            .collect::<Vec<_>>()
            .join("&");
        let headers = vec![(
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )];
        let (status, payload) = crate::util::configfetch::http_call(
            "POST",
            &self.tmpl.auth.token_url,
            &headers,
            Some(values.as_bytes()),
        )
        .map_err(|e| format!("failed to fetch the token > {e}"))?;
        if status != 200 {
            return Err(format!(
                "the token endpoint answered {status}: {}",
                String::from_utf8_lossy(&payload)
            ));
        }
        let path = if self.tmpl.auth.token_path.is_empty() {
            "access_token"
        } else {
            self.tmpl.auth.token_path.as_str()
        };
        let token = json_string(&payload, path);
        if token.is_empty() {
            return Err(format!("the token response has no token at {path}"));
        }
        let mut lifetime: i64 = 3600;
        if !self.tmpl.auth.expiry_path.is_empty() {
            let n = json_number(&payload, &self.tmpl.auth.expiry_path);
            if n > 0 {
                lifetime = n;
            }
        }
        if lifetime > 60 {
            lifetime -= 60;
        }
        *guard = (
            token.clone(),
            Some(Instant::now() + Duration::from_secs(lifetime.max(1) as u64)),
        );
        Ok(token)
    }

    fn invalidate_token(&self) {
        *self.token.lock_ok() = (String::new(), None);
    }

    fn auth_headers(&self, vars: &[(String, String)]) -> Result<Vec<(String, String)>, String> {
        match self.tmpl.auth.kind.as_str() {
            "" | "none" => Ok(Vec::new()),
            "static" | "oauth2" => {
                let mut vars = vars.to_vec();
                if self.tmpl.auth.kind == "oauth2" {
                    vars.push(("token".to_string(), self.access_token()?));
                }
                Ok(self
                    .tmpl
                    .auth
                    .header
                    .iter()
                    .map(|(k, v)| (k.clone(), subst(v, &vars)))
                    .collect())
            }
            "basic" => {
                let user = subst(&self.tmpl.auth.username, vars);
                let pass = subst(&self.tmpl.auth.password, vars);
                let enc =
                    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
                Ok(vec![("Authorization".to_string(), format!("Basic {enc}"))])
            }
            other => Err(format!("unsupported auth type: {other}")),
        }
    }

    fn do_call(
        &self,
        op: &Op,
        presigned: bool,
        vars: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String> {
        let url = if presigned {
            op.url.clone()
        } else {
            subst(&op.url, vars)
        };
        let mut backoff = INITIAL_BACKOFF;
        let mut last_err = String::from("the service did not answer");
        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                std::thread::sleep(jitter(backoff));
                backoff = std::cmp::min(backoff * 2, MAX_BACKOFF);
            }
            let mut headers = Vec::new();
            if !presigned {
                match self.auth_headers(vars) {
                    Ok(h) => headers.extend(h),
                    Err(e) => {
                        last_err = e;
                        continue;
                    }
                }
            }
            for (k, v) in &op.headers {
                headers.push((k.clone(), subst(v, vars)));
            }
            let method = if op.method.is_empty() {
                "GET"
            } else {
                op.method.as_str()
            };
            match crate::util::configfetch::http_call(method, &url, &headers, body) {
                Ok((status, payload)) => {
                    if status == 401 && self.tmpl.auth.kind == "oauth2" && !presigned {
                        self.invalidate_token();
                        last_err = "the service rejected the token".into();
                        continue;
                    }
                    if self.retryable(status, &payload) {
                        last_err = format!("the service answered {status}");
                        continue;
                    }
                    return Ok((status, payload));
                }
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn run(
        &self,
        op: &Op,
        vars: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String> {
        if op.href_path.is_empty() {
            return self.do_call(op, false, vars, body);
        }
        let (status, payload) = self.do_call(op, false, vars, None)?;
        if !(200..300).contains(&status) {
            return Ok((status, payload));
        }
        let href = json_string(&payload, &op.href_path);
        if href.is_empty() {
            return Err(format!("the response has no href at {}", op.href_path));
        }
        let step2 = Op {
            method: op.href_method.clone(),
            url: href,
            ..Op::default()
        };
        self.do_call(&step2, true, vars, body)
    }

    pub(crate) fn put(&self, name: &str, data: &[u8]) -> Result<(), String> {
        let mut vars = self.base_vars();
        vars.push(("name".into(), self.stored_name(name)));
        let body = if self.tmpl.put.body.is_empty() {
            data.to_vec()
        } else {
            vars.push((
                "data".into(),
                base64::engine::general_purpose::STANDARD.encode(data),
            ));
            subst(&self.tmpl.put.body, &vars).into_bytes()
        };
        let (status, payload) = self.run(&self.tmpl.put, &vars, Some(&body))?;
        if !(200..300).contains(&status) {
            return Err(format!(
                "put of {name} answered {status}: {}",
                String::from_utf8_lossy(&payload)
            ));
        }
        Ok(())
    }

    pub(crate) fn get(&self, name: &str) -> Result<Vec<u8>, String> {
        let mut vars = self.base_vars();
        vars.push(("name".into(), self.stored_name(name)));
        let (status, payload) = self.run(&self.tmpl.get, &vars, None)?;
        match status {
            200..=299 => Ok(payload),
            404 => Err(format!("xdrive: {name} not found")),
            other => Err(format!(
                "get of {name} answered {other}: {}",
                String::from_utf8_lossy(&payload)
            )),
        }
    }

    pub(crate) fn delete(&self, name: &str) -> Result<(), String> {
        let mut vars = self.base_vars();
        vars.push(("name".into(), self.stored_name(name)));
        let (status, payload) = self.run(&self.tmpl.delete, &vars, None)?;
        if status == 404 || (200..300).contains(&status) {
            return Ok(());
        }
        Err(format!(
            "delete of {name} answered {status}: {}",
            String::from_utf8_lossy(&payload)
        ))
    }

    pub(crate) fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        let mut vars = self.base_vars();
        let flat = self.stored_name(prefix);
        vars.push(("prefix".into(), flat.clone()));
        let (status, payload) = self.run(&self.tmpl.list, &vars, None)?;
        if status == 404 {
            return Ok(Vec::new());
        }
        if !(200..300).contains(&status) {
            return Err(format!(
                "list of {prefix} answered {status}: {}",
                String::from_utf8_lossy(&payload)
            ));
        }
        let text = String::from_utf8_lossy(&payload);
        let matches: Vec<String> = self
            .names
            .captures_iter(&text)
            .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
            .collect();
        if !self.tmpl.flatten {
            return Ok(matches);
        }
        Ok(flatten_entries(&flat, matches))
    }
}

/// 官方 flatten 的 list 分支：只保留 `<flat>~` 开头的名字，去掉前缀与后续层级，
/// 每个「一层」名字只留第一次出现。
fn flatten_entries(flat: &str, matches: Vec<String>) -> Vec<String> {
    let want = format!("{flat}~");
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for name in matches {
        let Some(rest) = name.strip_prefix(&want) else {
            continue;
        };
        if rest.is_empty() {
            continue;
        }
        let rest = match rest.find('~') {
            Some(i) => &rest[..i],
            None => rest,
        };
        if seen.insert(rest.to_string()) {
            out.push(rest.to_string());
        }
    }
    out
}

/// 官方 `maxTemplateConcurrency` 与默认值：配置为 0 时按 64，超过 256 时截到 256。
pub(crate) fn concurrency_of(tmpl: &serde_json::Value) -> usize {
    let n = tmpl
        .get("concurrency")
        .and_then(|x| x.as_u64())
        .unwrap_or(0) as usize;
    match n {
        0 => DEFAULT_CONCURRENCY,
        n if n > MAX_CONCURRENCY => MAX_CONCURRENCY,
        n => n,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpl() -> serde_json::Value {
        serde_json::json!({
            "put": {"method": "PUT", "url": "http://127.0.0.1:1/{folder}/{name}"},
            "get": {"url": "http://127.0.0.1:1/{folder}/{name}"},
            "delete": {"method": "DELETE", "url": "http://127.0.0.1:1/{folder}/{name}"},
            "list": {"url": "http://127.0.0.1:1/{folder}?prefix={prefix}", "namesRegex": "\\\"name\\\":\\\"(.*?)\\\""}
        })
    }

    #[test]
    fn subst_replaces_known_vars() {
        let vars = vec![("folder".to_string(), "f".to_string())];
        assert_eq!(subst("x/{folder}/{unknown}", &vars), "x/f/{unknown}");
    }

    #[test]
    fn parse_requires_all_four_ops() {
        let mut t = tmpl();
        t["put"]["url"] = serde_json::json!("");
        let err = Template::parse(&t).unwrap_err();
        assert_eq!(err, "template needs put, get, list and delete operations");
    }

    #[test]
    fn parse_requires_one_capture_group() {
        let mut t = tmpl();
        t["list"]["namesRegex"] = serde_json::json!("nothing");
        assert_eq!(
            Template::parse(&t).unwrap_err(),
            "namesRegex needs one capture group"
        );
    }

    #[test]
    fn flatten_list_keeps_one_level() {
        let s = TemplateStorage::build(
            &serde_json::json!({
                "flatten": true,
                "put": {"url": "http://x/{name}"},
                "get": {"url": "http://x/{name}"},
                "delete": {"url": "http://x/{name}"},
                "list": {"url": "http://x?p={prefix}", "namesRegex": "\"(.*?)\""}
            }),
            "f",
            &[],
        )
        .unwrap();
        let text =
            b"\"streams~s1~c2s~a~0\" \"streams~s1~c2s~b~1\" \"streams~s1~other\" \"streams~s2\"";
        // flatten 模式下名字已被 `storedName` 用 `~` 替掉了 `/`；
        // 这里模拟「列 c2s 目录」，同级无关项（other）必须被过滤掉。
        let matches: Vec<String> = s
            .names
            .captures_iter(&String::from_utf8_lossy(text))
            .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
            .collect();
        assert_eq!(
            flatten_entries("streams~s1~c2s", matches),
            vec!["a".to_string(), "b".to_string()]
        );
    }

    #[test]
    fn concurrency_is_clamped() {
        assert_eq!(concurrency_of(&serde_json::json!({})), 64);
        assert_eq!(
            concurrency_of(&serde_json::json!({"concurrency": 999})),
            256
        );
        assert_eq!(concurrency_of(&serde_json::json!({"concurrency": 8})), 8);
    }

    fn minimal_tmpl() -> serde_json::Value {
        serde_json::json!({
            "put": {"url": "http://x/{name}"},
            "get": {"url": "http://x/{name}"},
            "delete": {"url": "http://x/{name}"},
            "list": {"url": "http://x?p={prefix}", "namesRegex": r#""(.*?)""#}
        })
    }

    #[test]
    fn str_of_extracts_string_or_empty() {
        assert_eq!(str_of(&serde_json::json!({"k": "v"}), "k"), "v");
        assert_eq!(str_of(&serde_json::json!({"k": 1}), "k"), "");
        assert_eq!(str_of(&serde_json::json!({}), "k"), "");
        assert_eq!(str_of(&serde_json::json!("x"), "k"), "");
    }

    #[test]
    fn map_of_collects_object_values() {
        let m = map_of(&serde_json::json!({"h": {"a": "1", "b": "2"}}), "h");
        let mut sorted = m.clone();
        sorted.sort();
        assert_eq!(
            sorted,
            vec![
                ("a".to_string(), "1".to_string()),
                ("b".to_string(), "2".to_string())
            ]
        );
        // 非 object、缺失、值非字符串都回落为空串/空表。
        assert!(map_of(&serde_json::json!({"h": [1]}), "h").is_empty());
        assert!(map_of(&serde_json::json!({}), "h").is_empty());
        let m2 = map_of(&serde_json::json!({"h": {"n": 5}}), "h");
        assert_eq!(m2, vec![("n".to_string(), String::new())]);
    }

    #[test]
    fn op_of_none_and_full_fields() {
        assert_eq!(op_of(None).method, "");
        let v = serde_json::json!({
            "method": "PUT", "url": "u", "headers": {"k": "v"}, "body": "b",
            "namesRegex": "r", "hrefPath": "h", "hrefMethod": "POST"
        });
        let op = op_of(Some(&v));
        assert_eq!(op.method, "PUT");
        assert_eq!(op.url, "u");
        assert_eq!(op.headers, vec![("k".to_string(), "v".to_string())]);
        assert_eq!(op.body, "b");
        assert_eq!(op.names_regex, "r");
        assert_eq!(op.href_path, "h");
        assert_eq!(op.href_method, "POST");
    }

    #[test]
    fn parse_rejects_non_object_missing_regex_and_bad_regex() {
        assert!(Template::parse(&serde_json::json!("x"))
            .unwrap_err()
            .contains("non-object"));

        let mut t = minimal_tmpl();
        t["list"]["namesRegex"] = serde_json::json!("");
        assert_eq!(
            Template::parse(&t).unwrap_err(),
            "template list needs a namesRegex"
        );

        let mut t2 = minimal_tmpl();
        t2["list"]["namesRegex"] = serde_json::json!("[");
        assert!(Template::parse(&t2)
            .unwrap_err()
            .starts_with("bad namesRegex"));
    }

    #[test]
    fn parse_full_config_fields() {
        let v = serde_json::json!({
            "flatten": true,
            "concurrency": 128,
            "auth": {"type": "basic", "username": "u", "password": "p",
                     "header": {"X": "y"}, "tokenUrl": "t", "form": {"a": "b"},
                     "tokenPath": "tp", "expiryPath": "ep"},
            "put": {"url": "http://x/{name}"},
            "get": {"url": "http://x/{name}"},
            "delete": {"url": "http://x/{name}"},
            "list": {"url": "http://x?p={prefix}", "namesRegex": r#""(.*?)""#,
                     "hrefPath": "href.url", "hrefMethod": "POST"},
            "retry": {"status": [429, 503], "rateReason": "error.code"}
        });
        let (tmpl, _re) = Template::parse(&v).unwrap();
        assert!(tmpl.flatten);
        assert_eq!(tmpl.concurrency, 128);
        assert_eq!(tmpl.auth.kind, "basic");
        assert_eq!(tmpl.auth.username, "u");
        assert_eq!(tmpl.auth.password, "p");
        assert_eq!(tmpl.auth.header, vec![("X".to_string(), "y".to_string())]);
        assert_eq!(tmpl.auth.token_url, "t");
        assert_eq!(tmpl.auth.form, vec![("a".to_string(), "b".to_string())]);
        assert_eq!(tmpl.auth.token_path, "tp");
        assert_eq!(tmpl.auth.expiry_path, "ep");
        assert_eq!(tmpl.list.href_path, "href.url");
        assert_eq!(tmpl.list.href_method, "POST");
        assert_eq!(tmpl.retry_status, vec![429u16, 503]);
        assert_eq!(tmpl.retry_rate_reason, "error.code");
    }

    #[test]
    fn subst_edge_cases() {
        assert_eq!(subst("", &[]), "");
        assert_eq!(subst("no placeholder", &[]), "no placeholder");
        let vars = vec![
            ("a".to_string(), "1".to_string()),
            ("b".to_string(), "2".to_string()),
        ];
        assert_eq!(subst("{a}-{b}", &vars), "1-2");
        // 未知占位原样保留。
        assert_eq!(subst("{a}-{z}", &vars), "1-{z}");
    }

    #[test]
    fn json_walk_string_and_number() {
        let root = serde_json::json!({"a": {"b": "hello", "n": 42, "f": 3.9}, "arr": [1, 2]});
        assert_eq!(
            json_walk(&root, "a.b").and_then(|x| x.as_str()),
            Some("hello")
        );
        assert!(json_walk(&root, "a.missing").is_none());
        assert!(json_walk(&root, "a.b.c").is_none());
        assert!(json_walk(&root, "missing.x").is_none());

        assert_eq!(json_string(r#"{"a":{"b":"hi"}}"#.as_bytes(), "a.b"), "hi");
        assert_eq!(json_string(b"not json", "a.b"), "");
        assert_eq!(json_string(r#"{"a":1}"#.as_bytes(), "a"), "");
        assert_eq!(json_string(r#"{"a":1}"#.as_bytes(), "missing"), "");

        assert_eq!(json_number(r#"{"n":42}"#.as_bytes(), "n"), 42);
        assert_eq!(json_number(r#"{"f":3.9}"#.as_bytes(), "f"), 3);
        assert_eq!(json_number(b"not json", "n"), 0);
        assert_eq!(json_number(r#"{"n":"x"}"#.as_bytes(), "n"), 0);
        assert_eq!(json_number(r#"{}"#.as_bytes(), "n"), 0);
    }

    #[test]
    fn jitter_stays_in_half_range() {
        let b = Duration::from_millis(200);
        for _ in 0..50 {
            let j = jitter(b);
            assert!(j >= b / 2 && j < b, "jitter={j:?}");
        }
        assert_eq!(jitter(Duration::ZERO), Duration::ZERO);
    }

    #[test]
    fn base_vars_folder_and_secrets() {
        let s = TemplateStorage::build(&minimal_tmpl(), "f", &["ak".to_string(), "sk".to_string()])
            .unwrap();
        assert_eq!(
            s.base_vars(),
            vec![
                ("folder".to_string(), "f".to_string()),
                ("secret0".to_string(), "ak".to_string()),
                ("secret1".to_string(), "sk".to_string()),
            ]
        );
    }

    #[test]
    fn stored_name_flatten_swaps_slash() {
        let flat = TemplateStorage::build(
            &serde_json::json!({
                "flatten": true,
                "put": {"url": "http://x/{name}"}, "get": {"url": "http://x/{name}"},
                "delete": {"url": "http://x/{name}"},
                "list": {"url": "http://x?p={prefix}", "namesRegex": r#""(.*?)""#}
            }),
            "f",
            &[],
        )
        .unwrap();
        assert_eq!(flat.stored_name("a/b/c"), "a~b~c");

        let plain = TemplateStorage::build(&minimal_tmpl(), "f", &[]).unwrap();
        assert_eq!(plain.stored_name("a/b/c"), "a/b/c");
    }

    #[test]
    fn retryable_status_and_rate_reason() {
        let v = serde_json::json!({
            "put": {"url": "http://x/{name}"}, "get": {"url": "http://x/{name}"},
            "delete": {"url": "http://x/{name}"},
            "list": {"url": "http://x?p={prefix}", "namesRegex": r#""(.*?)""#},
            "retry": {"status": [429, 503], "rateReason": "error.code"}
        });
        let s = TemplateStorage::build(&v, "f", &[]).unwrap();
        assert!(s.retryable(429, b""));
        assert!(s.retryable(503, b""));
        assert!(!s.retryable(500, b""));
        // 403 + rateReason：payload 中该路径非空才重试。
        assert!(s.retryable(403, r#"{"error":{"code":"rate_limit"}}"#.as_bytes()));
        assert!(!s.retryable(403, r#"{"error":{"code":""}}"#.as_bytes()));
        assert!(!s.retryable(403, b"not json"));
        assert!(!s.retryable(200, b""));

        // 未配置 rateReason 时 403 不重试。
        let s2 = TemplateStorage::build(&minimal_tmpl(), "f", &[]).unwrap();
        assert!(!s2.retryable(403, r#"{"error":{"code":"x"}}"#.as_bytes()));
    }

    #[test]
    fn invalidate_token_clears_cache() {
        let s = TemplateStorage::build(&minimal_tmpl(), "f", &[]).unwrap();
        {
            let mut g = s.token.lock_ok();
            *g = ("cached".to_string(), Some(std::time::Instant::now()));
        }
        assert!(!s.token.lock_ok().0.is_empty());
        s.invalidate_token();
        let g = s.token.lock_ok();
        assert!(g.0.is_empty());
        assert!(g.1.is_none());
    }

    #[test]
    fn auth_headers_none_static_basic_unknown() {
        // 无 auth 配置 → 空头。
        let s = TemplateStorage::build(&minimal_tmpl(), "f", &["ak".to_string()]).unwrap();
        assert!(s.auth_headers(&[]).unwrap().is_empty());

        // static：模板变量替换，不触网。
        let v = serde_json::json!({
            "auth": {"type": "static", "header": {"Authorization": "Bearer {secret0}", "X-Folder": "{folder}"}},
            "put": {"url": "http://x/{name}"}, "get": {"url": "http://x/{name}"},
            "delete": {"url": "http://x/{name}"},
            "list": {"url": "http://x?p={prefix}", "namesRegex": r#""(.*?)""#}
        });
        let s = TemplateStorage::build(&v, "f", &["ak".to_string()]).unwrap();
        let vars = s.base_vars();
        let h = s.auth_headers(&vars).unwrap();
        assert!(h
            .iter()
            .any(|(k, val)| k == "Authorization" && val == "Bearer ak"));
        assert!(h.iter().any(|(k, val)| k == "X-Folder" && val == "f"));

        // basic：base64(user:pass)，变量替换。
        let vb = serde_json::json!({
            "auth": {"type": "basic", "username": "{folder}-user", "password": "{secret0}"},
            "put": {"url": "http://x/{name}"}, "get": {"url": "http://x/{name}"},
            "delete": {"url": "http://x/{name}"},
            "list": {"url": "http://x?p={prefix}", "namesRegex": r#""(.*?)""#}
        });
        let sb = TemplateStorage::build(&vb, "f", &["ak".to_string()]).unwrap();
        let hb = sb.auth_headers(&sb.base_vars()).unwrap();
        let expected = base64::engine::general_purpose::STANDARD.encode("f-user:ak");
        assert_eq!(
            hb,
            vec![("Authorization".to_string(), format!("Basic {expected}"))]
        );

        // 未知 auth 类型报错。
        let vu = serde_json::json!({
            "auth": {"type": "weird"},
            "put": {"url": "http://x/{name}"}, "get": {"url": "http://x/{name}"},
            "delete": {"url": "http://x/{name}"},
            "list": {"url": "http://x?p={prefix}", "namesRegex": r#""(.*?)""#}
        });
        let su = TemplateStorage::build(&vu, "f", &[]).unwrap();
        assert!(su
            .auth_headers(&[])
            .unwrap_err()
            .contains("unsupported auth type: weird"));
    }

    #[test]
    fn flatten_entries_edge_cases() {
        // 前缀不匹配、空 rest 跳过。
        assert!(
            flatten_entries("flat", vec!["other~a".to_string(), "flat~".to_string()]).is_empty()
        );
        // 多层只取第一段。
        assert_eq!(
            flatten_entries("flat", vec!["flat~a~b~c".to_string()]),
            vec!["a".to_string()]
        );
        // 同一级名去重。
        assert_eq!(
            flatten_entries("flat", vec!["flat~a~x".to_string(), "flat~a~y".to_string()]),
            vec!["a".to_string()]
        );
        // 无后续层级。
        assert_eq!(
            flatten_entries("flat", vec!["flat~a".to_string()]),
            vec!["a".to_string()]
        );
    }

    #[test]
    fn concurrency_boundaries() {
        assert_eq!(
            concurrency_of(&serde_json::json!({"concurrency": 256})),
            256
        );
        assert_eq!(concurrency_of(&serde_json::json!({"concurrency": 1})), 1);
        assert_eq!(concurrency_of(&serde_json::json!({"concurrency": -1})), 64);
    }
}
