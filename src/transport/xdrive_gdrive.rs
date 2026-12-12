//! `xdrive` 的 `service: "google-drive"` 后端（官方 `transport/internet/xdrive/drive.go`）。
//!
//! Drive 没有 PUT 语义，只能用 `files.create`（带 `?fields=id`）造对象：小载荷
//! （≤ 12000 字节）把 base64 塞进 `description`，大载荷走 multipart/related 上传；
//! 读取一律 `?alt=media`，body 为空再回退读 `description` 的 base64。名字里的 `/`
//! 全部换成 `~`（`flatSeparator`），所以“目录”只是名字前缀，`List` 用
//! `name contains '<flat>~'` 查一层。
//!
//! OAuth 走 refresh token 换 access token：缓存到 `expires_in - 60s`，剩余不足
//! 1/5 时后台预刷新，401 立刻作废重换，`invalid_grant`/`invalid_client`/
//! `unauthorized_client` 视为凭据作废（重试无意义）。

use crate::util::lockok::LockOk;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const FLAT_SEPARATOR: char = '~';
const BOUNDARY: &str = "xdrive-boundary";
const PAGE_SIZE: usize = 1000;
const MAX_ATTEMPTS: usize = 8;
const INLINE_LIMIT: usize = 12000;
const MAX_RESPONSE: usize = 32 << 20;

/// 三个端点默认指向 Google；`RXRAY_XDRIVE_*` 只给本地 e2e 改指向（
/// 对应官方测试里可替换的 `driveTokenURL` / `driveFilesURL` / `driveUploadURL`）。
const DEFAULT_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const DEFAULT_FILES_URL: &str = "https://www.googleapis.com/drive/v3/files";
const DEFAULT_UPLOAD_URL: &str =
    "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name";

const INITIAL_BACKOFF: Duration = Duration::from_millis(200);
const MAX_BACKOFF: Duration = Duration::from_secs(8);
const COOLDOWN: Duration = Duration::from_secs(2);
const TOKEN_REFRESH_BACKOFF: Duration = Duration::from_secs(30);
const MAX_TOKEN_BACKOFF: Duration = Duration::from_secs(300);

fn flatten(name: &str) -> String {
    name.replace('/', &FLAT_SEPARATOR.to_string())
}

/// 官方 `quoteDriveValue`：只转义反斜杠与单引号（Drive 查询语法里是字符串字面量）。
fn quote_value(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

/// 查询参数编码：保留 RFC3986 unreserved，其余 `%XX`。
fn encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn jitter(backoff: Duration) -> Duration {
    let half = backoff / 2;
    if half.is_zero() {
        return backoff;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    half + Duration::from_nanos(nanos % (half.as_nanos().max(1) as u64))
}

#[derive(Debug)]
struct TokenState {
    token: String,
    expiry: Instant,
    lifetime: Duration,
    refreshing: bool,
    /// 凭据被拒（`invalid_grant` 等）后不再重试。
    auth_err: Option<String>,
    /// 临时失败（网络/5xx）后的最短重试时间。
    retry_at: Option<Instant>,
    last_err: Option<String>,
}

impl Default for TokenState {
    fn default() -> Self {
        Self {
            token: String::new(),
            expiry: Instant::now(),
            lifetime: Duration::ZERO,
            refreshing: false,
            auth_err: None,
            retry_at: None,
            last_err: None,
        }
    }
}

pub(crate) struct GDriveStorage {
    token_url: String,
    files_url: String,
    upload_url: String,
    folder: String,
    client_id: String,
    client_secret: String,
    refresh_token: String,
    token: Mutex<TokenState>,
    ids: Mutex<HashMap<String, String>>,
    backoff: Mutex<Duration>,
    cool_until: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for GDriveStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GDriveStorage")
            .field("folder", &self.folder)
            .finish()
    }
}

fn auth_error(code: &str) -> String {
    format!(
        "Google rejected the OAuth credentials ({code}); create a new refresh token, see the XDRIVE setup guide"
    )
}

fn is_auth_error(msg: &str) -> bool {
    msg.contains("Google rejected the OAuth credentials")
}

fn retryable(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 504)
}

fn rate_limited(payload: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return false;
    };
    let err = &v["error"];
    if err["status"].as_str() == Some("RESOURCE_EXHAUSTED") {
        return true;
    }
    err["errors"]
        .as_array()
        .map(|items| {
            items.iter().any(|i| {
                matches!(
                    i["reason"].as_str(),
                    Some("rateLimitExceeded")
                        | Some("userRateLimitExceeded")
                        | Some("sharingRateLimitExceeded")
                )
            })
        })
        .unwrap_or(false)
}

fn multipart_body(metadata: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(metadata.len() + data.len() + 160);
    out.extend_from_slice(
        format!("--{BOUNDARY}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n").as_bytes(),
    );
    out.extend_from_slice(metadata);
    out.extend_from_slice(
        format!("\r\n--{BOUNDARY}\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes(),
    );
    out.extend_from_slice(data);
    out.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    out
}

impl GDriveStorage {
    pub(crate) fn build(x: &crate::conf::config::XdriveSettings) -> Result<Self, String> {
        let folder = x.remote_folder.clone().unwrap_or_default();
        if folder.is_empty() {
            return Err(r#"empty "remoteFolder", it must be a Google Drive folder id"#.into());
        }
        if x.secrets.len() != 3 {
            return Err(
                "Google Drive needs 3 secrets in order of ClientID, ClientSecret, RefreshToken"
                    .into(),
            );
        }
        for (i, s) in x.secrets.iter().enumerate() {
            if s.trim().is_empty() {
                return Err(format!("Google Drive secret {i} is empty"));
            }
        }
        Ok(Self {
            token_url: std::env::var("RXRAY_XDRIVE_TOKEN_URL")
                .unwrap_or_else(|_| DEFAULT_TOKEN_URL.to_string()),
            files_url: std::env::var("RXRAY_XDRIVE_FILES_URL")
                .unwrap_or_else(|_| DEFAULT_FILES_URL.to_string()),
            upload_url: std::env::var("RXRAY_XDRIVE_UPLOAD_URL")
                .unwrap_or_else(|_| DEFAULT_UPLOAD_URL.to_string()),
            folder,
            client_id: x.secrets[0].clone(),
            client_secret: x.secrets[1].clone(),
            refresh_token: x.secrets[2].clone(),
            token: Mutex::new(TokenState::default()),
            ids: Mutex::new(HashMap::new()),
            backoff: Mutex::new(INITIAL_BACKOFF),
            cool_until: Mutex::new(None),
        })
    }

    // ---- token ----------------------------------------------------------

    /// 换一次 access token，返回 `(token, 过期时长)`。
    fn fetch_token(&self) -> Result<(String, Duration), String> {
        let form = format!(
            "client_id={}&client_secret={}&refresh_token={}&grant_type=refresh_token",
            encode_component(&self.client_id),
            encode_component(&self.client_secret),
            encode_component(&self.refresh_token)
        );
        let (host, path) = split_url(&self.token_url)?;
        let (status, _, payload) = crate::util::configfetch::http_send(
            "POST",
            &host,
            &path,
            &[(
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            )],
            Some(form.as_bytes()),
        )
        .map_err(|e| format!("failed to refresh the access token > {e}"))?;
        if status != 200 {
            let code = serde_json::from_slice::<serde_json::Value>(&payload)
                .ok()
                .and_then(|v| v["error"].as_str().map(|s| s.to_string()))
                .unwrap_or_default();
            if matches!(
                code.as_str(),
                "invalid_grant" | "invalid_client" | "unauthorized_client"
            ) {
                return Err(auth_error(&code));
            }
            return Err(format!(
                "the token endpoint answered {status}: {}",
                String::from_utf8_lossy(&payload)
            ));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&payload)
            .map_err(|e| format!("failed to parse the token response > {e}"))?;
        let token = parsed["access_token"].as_str().unwrap_or_default();
        if token.is_empty() {
            return Err("the token endpoint returned no access token".into());
        }
        let secs = parsed["expires_in"].as_i64().unwrap_or(0).max(0);
        Ok((token.to_string(), Duration::from_secs(secs as u64)))
    }

    fn note_token_failure(st: &mut TokenState) {
        let backoff = st
            .retry_at
            .map(|_| Duration::ZERO)
            .unwrap_or(TOKEN_REFRESH_BACKOFF);
        // 逐次加倍，上限 5 分钟；首次用 30 s。
        let next = if backoff.is_zero() {
            TOKEN_REFRESH_BACKOFF
        } else {
            std::cmp::min(backoff * 2, MAX_TOKEN_BACKOFF)
        };
        st.retry_at = Some(Instant::now() + next);
    }

    fn store_token(st: &mut TokenState, token: String, lifetime: Duration) {
        let expiry = if lifetime > Duration::from_secs(60) {
            lifetime - Duration::from_secs(60)
        } else {
            lifetime
        };
        st.token = token;
        st.lifetime = lifetime;
        st.expiry = Instant::now() + expiry;
    }

    fn access_token(&self) -> Result<String, String> {
        {
            let mut st = self.token.lock_ok();
            if let Some(err) = st.auth_err.clone() {
                return Err(err);
            }
            if !st.token.is_empty() && Instant::now() < st.expiry {
                // 剩余不足 1/5 且没在刷新：顺手开一个后台刷新（失败不影响本次调用）。
                let prefetch = st.lifetime > Duration::ZERO
                    && st.expiry.saturating_duration_since(Instant::now()) < st.lifetime / 5
                    && !st.refreshing;
                if prefetch {
                    st.refreshing = true;
                }
                let token = st.token.clone();
                drop(st);
                if prefetch {
                    let _ = self.refresh_background();
                }
                return Ok(token);
            }
            if let Some(at) = st.retry_at {
                if Instant::now() < at {
                    if let Some(err) = st.last_err.clone() {
                        return Err(err);
                    }
                }
            }
        }
        match self.fetch_token() {
            Ok((token, lifetime)) => {
                let mut st = self.token.lock_ok();
                Self::store_token(&mut st, token.clone(), lifetime);
                st.retry_at = None;
                st.last_err = None;
                Ok(token)
            }
            Err(e) => {
                let mut st = self.token.lock_ok();
                if is_auth_error(&e) {
                    st.auth_err = Some(e.clone());
                }
                st.last_err = Some(e.clone());
                Self::note_token_failure(&mut st);
                Err(e)
            }
        }
    }

    fn refresh_background(&self) -> Result<(), String> {
        let out = self.fetch_token();
        let mut st = self.token.lock_ok();
        st.refreshing = false;
        match out {
            Ok((token, lifetime)) if st.auth_err.is_none() => {
                Self::store_token(&mut st, token, lifetime);
                st.retry_at = None;
                st.last_err = None;
                Ok(())
            }
            Ok(_) => Ok(()),
            Err(e) => {
                if is_auth_error(&e) && st.auth_err.is_none() {
                    st.auth_err = Some(e.clone());
                }
                st.last_err = Some(e);
                Self::note_token_failure(&mut st);
                Ok(())
            }
        }
    }

    fn invalidate_token(&self, used: &str) {
        let mut st = self.token.lock_ok();
        if st.token == used {
            st.token.clear();
        }
    }

    // ---- HTTP -----------------------------------------------------------

    fn cool(&self) {
        let until = Instant::now() + jitter(COOLDOWN);
        *self.cool_until.lock_ok() = Some(until);
    }

    fn wait_cool(&self) {
        let until = *self.cool_until.lock_ok();
        if let Some(until) = until {
            let now = Instant::now();
            if until > now {
                std::thread::sleep(until - now);
            }
        }
    }

    /// 带重试的 Drive 调用：8 次、指数退避 + jitter、401 换 token 重来、
    /// 403 + 限流原因与 429 进冷却、5xx 重试。
    fn do_call(
        &self,
        method: &str,
        url: &str,
        content_type: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String> {
        let mut backoff = *self.backoff.lock_ok();
        let mut last_err = String::from("Drive request failed");
        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                std::thread::sleep(std::cmp::min(jitter(backoff), MAX_BACKOFF));
                backoff = std::cmp::min(backoff * 2, MAX_BACKOFF);
            }
            self.wait_cool();
            let token = match self.access_token() {
                Ok(t) => t,
                Err(e) if is_auth_error(&e) => return Err(e),
                Err(e) => {
                    last_err = e;
                    continue;
                }
            };
            let (host, target) = split_url(url)?;
            let mut headers = vec![("Authorization".to_string(), format!("Bearer {token}"))];
            if !content_type.is_empty() {
                headers.push(("Content-Type".to_string(), content_type.to_string()));
            }
            let (status, _, payload) =
                match crate::util::configfetch::http_send(method, &host, &target, &headers, body) {
                    Ok(v) => v,
                    Err(e) => {
                        last_err = format!("Drive request failed > {e}");
                        continue;
                    }
                };
            if payload.len() > MAX_RESPONSE {
                return Err(format!(
                    "Drive response exceeds the {MAX_RESPONSE} byte cap"
                ));
            }
            if status == 401 {
                self.invalidate_token(&token);
                last_err = "Drive rejected the access token".into();
                continue;
            }
            if status == 403 && rate_limited(&payload) {
                last_err = format!(
                    "Drive is rate limiting: {}",
                    String::from_utf8_lossy(&payload)
                );
                self.cool();
                continue;
            }
            if retryable(status) {
                last_err = format!(
                    "Drive answered {status}: {}",
                    String::from_utf8_lossy(&payload)
                );
                if status == 429 {
                    self.cool();
                }
                continue;
            }
            *self.backoff.lock_ok() = INITIAL_BACKOFF;
            return Ok((status, payload));
        }
        *self.backoff.lock_ok() = std::cmp::min(backoff, MAX_BACKOFF);
        Err(last_err)
    }

    // ---- 名字 → id 缓存 --------------------------------------------------

    fn remember(&self, name: &str, id: &str) {
        self.ids
            .lock()
            .unwrap()
            .insert(name.to_string(), id.to_string());
    }

    fn forget(&self, name: &str) {
        self.ids.lock_ok().remove(name);
    }

    fn cached(&self, name: &str) -> Option<String> {
        self.ids.lock_ok().get(name).cloned()
    }

    /// `query` 一次 Drive 列举，返回 `name -> (id, description)`。
    fn query(&self, condition: &str) -> Result<HashMap<String, (String, String)>, String> {
        let mut found = HashMap::new();
        let mut page_token = String::new();
        loop {
            let mut query = format!(
                "q={}&fields={}&pageSize={}&supportsAllDrives=true&includeItemsFromAllDrives=true",
                encode_component(&format!(
                    "'{}' in parents and trashed = false and {}",
                    quote_value(&self.folder),
                    condition
                )),
                encode_component("nextPageToken,files(id,name,description)"),
                PAGE_SIZE
            );
            if !page_token.is_empty() {
                query.push_str(&format!("&pageToken={}", encode_component(&page_token)));
            }
            let url = format!("{}?{query}", self.files_url);
            let (status, payload) = self.do_call("GET", &url, "", None)?;
            if status != 200 {
                return Err(format!(
                    "Drive listing answered {status}: {}",
                    String::from_utf8_lossy(&payload)
                ));
            }
            let parsed: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|e| format!("failed to parse the Drive listing > {e}"))?;
            for file in parsed["files"].as_array().cloned().unwrap_or_default() {
                let name = file["name"].as_str().unwrap_or_default();
                let id = file["id"].as_str().unwrap_or_default();
                let desc = file["description"].as_str().unwrap_or_default();
                if name.is_empty() || id.is_empty() {
                    continue;
                }
                found.insert(name.to_string(), (id.to_string(), desc.to_string()));
                self.remember(name, id);
            }
            page_token = parsed["nextPageToken"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            if page_token.is_empty() {
                return Ok(found);
            }
        }
    }

    fn resolve(&self, flat: &str) -> Result<String, String> {
        if let Some(id) = self.cached(flat) {
            return Ok(id);
        }
        let found = self.query(&format!("name = '{}'", quote_value(flat)))?;
        found
            .get(flat)
            .map(|(id, _)| id.clone())
            .ok_or_else(|| "not found".to_string())
    }

    // ---- 四个操作 --------------------------------------------------------

    pub(crate) fn put(&self, name: &str, data: &[u8]) -> Result<(), String> {
        if data.len() <= INLINE_LIMIT {
            self.create(name, &base64_encode(data))?;
            Ok(())
        } else {
            self.put_media(name, data)
        }
    }

    /// 小对象：`description` 里放 base64，body 为空。
    fn create(&self, name: &str, description: &str) -> Result<String, String> {
        let flat = flatten(name);
        let body = serde_json::json!({
            "name": flat,
            "parents": [self.folder],
            "description": description,
        })
        .to_string();
        let (status, payload) = self.do_call(
            "POST",
            &format!("{}?fields=id", self.files_url),
            "application/json; charset=UTF-8",
            Some(body.as_bytes()),
        )?;
        if status != 200 {
            return Err(format!(
                "Drive rejected the inline upload of {name} with {status}: {}",
                String::from_utf8_lossy(&payload)
            ));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&payload)
            .map_err(|e| format!("failed to parse the Drive upload response > {e}"))?;
        let id = parsed["id"].as_str().unwrap_or_default().to_string();
        if !id.is_empty() {
            self.remember(&flat, &id);
        }
        Ok(id)
    }

    fn put_media(&self, name: &str, data: &[u8]) -> Result<(), String> {
        let flat = flatten(name);
        let metadata = serde_json::json!({
            "name": flat,
            "parents": [self.folder],
        })
        .to_string();
        let body = multipart_body(metadata.as_bytes(), data);
        let (status, payload) = self.do_call(
            "POST",
            &self.upload_url,
            &format!("multipart/related; boundary={BOUNDARY}"),
            Some(&body),
        )?;
        if status != 200 {
            return Err(format!(
                "Drive upload of {name} answered {status}: {}",
                String::from_utf8_lossy(&payload)
            ));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&payload)
            .map_err(|e| format!("failed to parse the Drive upload response > {e}"))?;
        if let Some(id) = parsed["id"].as_str() {
            if !id.is_empty() {
                self.remember(&flat, id);
            }
        }
        Ok(())
    }

    pub(crate) fn get(&self, name: &str) -> Result<Vec<u8>, String> {
        let flat = flatten(name);
        let id = self.resolve(&flat)?;
        let (status, payload) = self.do_call(
            "GET",
            &format!(
                "{}/{}?alt=media&supportsAllDrives=true",
                self.files_url,
                encode_component(&id)
            ),
            "",
            None,
        )?;
        if status == 404 {
            self.forget(&flat);
            return Err("not found".into());
        }
        if status != 200 {
            return Err(format!(
                "Drive answered {status} for the body of {id}: {}",
                String::from_utf8_lossy(&payload)
            ));
        }
        if !payload.is_empty() {
            return Ok(payload);
        }
        // 空 body = 内联对象，数据在 description 的 base64 里。
        let (status, payload) = self.do_call(
            "GET",
            &format!(
                "{}/{}?fields=description&supportsAllDrives=true",
                self.files_url,
                encode_component(&id)
            ),
            "",
            None,
        )?;
        if status == 404 {
            self.forget(&flat);
            return Err("not found".into());
        }
        if status != 200 {
            return Err(format!(
                "Drive answered {status} for the description of {id}: {}",
                String::from_utf8_lossy(&payload)
            ));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&payload)
            .map_err(|e| format!("failed to parse the description of {id} > {e}"))?;
        let desc = parsed["description"].as_str().unwrap_or_default();
        if desc.is_empty() {
            return Ok(Vec::new());
        }
        base64_decode(desc).ok_or_else(|| "the inline data is not valid base64".to_string())
    }

    fn delete_id(&self, flat: &str, id: &str) -> Result<(), String> {
        let (status, payload) = self.do_call(
            "DELETE",
            &format!(
                "{}/{}?supportsAllDrives=true",
                self.files_url,
                encode_component(id)
            ),
            "",
            None,
        )?;
        self.forget(flat);
        match status {
            200 | 204 | 404 => Ok(()),
            _ => Err(format!(
                "Drive deletion of {flat} answered {status}: {}",
                String::from_utf8_lossy(&payload)
            )),
        }
    }

    pub(crate) fn delete(&self, name: &str) -> Result<(), String> {
        let flat = flatten(name);
        match self.resolve(&flat) {
            Ok(id) => self.delete_id(&flat, &id)?,
            Err(e) if e == "not found" => {}
            Err(e) => return Err(e),
        }
        // 递归删子对象：`name contains '<flat>~'` 一次列举，8 路并发删除。
        let children = self.query(&format!(
            "name contains '{}'",
            quote_value(&format!("{flat}{FLAT_SEPARATOR}"))
        ))?;
        let items: Vec<(String, String)> =
            children.into_iter().map(|(n, (id, _))| (n, id)).collect();
        let mut first: Option<String> = None;
        let mut pending: Vec<(String, String)> = items;
        while !pending.is_empty() {
            let chunk: Vec<(String, String)> = pending.drain(..pending.len().min(8)).collect();
            std::thread::scope(|scope| {
                let handles: Vec<_> = chunk
                    .into_iter()
                    .map(|(n, id)| scope.spawn(move || self.delete_id(&n, &id)))
                    .collect();
                for h in handles {
                    if let Ok(Err(e)) = h.join() {
                        if first.is_none() {
                            first = Some(e);
                        }
                    }
                }
            });
        }
        match first {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// 一层列举：`name contains '<flat>~'`，取 `~` 之后的第一段。
    pub(crate) fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        let flat = format!("{}{FLAT_SEPARATOR}", flatten(prefix));
        let found = self.query(&format!("name contains '{}'", quote_value(&flat)))?;
        let mut seen = std::collections::HashSet::new();
        let mut entries = Vec::new();
        for name in found.keys() {
            let Some(rest) = name.strip_prefix(&flat) else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }
            let rest = rest.split(FLAT_SEPARATOR).next().unwrap_or(rest);
            if rest.is_empty() || !seen.insert(rest.to_string()) {
                continue;
            }
            entries.push(rest.to_string());
        }
        Ok(entries)
    }
}

/// 拆 `scheme://authority/path?query` 成 `(scheme://authority, /path?query)`。
fn split_url(url: &str) -> Result<(String, String), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("invalid endpoint URL: {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    Ok((format!("{scheme}://{authority}"), path.to_string()))
}

fn base64_encode(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flatten_replaces_slashes() {
        assert_eq!(flatten("streams/s1/c2s"), "streams~s1~c2s");
    }

    #[test]
    fn quote_escapes_backslash_and_quote() {
        assert_eq!(quote_value(r"a'b\c"), r"a\'b\\c");
    }

    #[test]
    fn jitter_never_exceeds_backoff() {
        let b = Duration::from_millis(200);
        assert!(jitter(b) <= b);
    }

    #[test]
    fn multipart_layout() {
        let body = multipart_body(b"{\"name\":\"x\"}", b"payload");
        let text = String::from_utf8_lossy(&body);
        assert!(text.starts_with("--xdrive-boundary\r\nContent-Type: application/json"));
        assert!(text.contains("\r\n\r\npayload\r\n--xdrive-boundary--\r\n"));
    }

    #[test]
    fn rate_limit_detection() {
        let body = br#"{"error":{"errors":[{"reason":"userRateLimitExceeded"}],"status":"RESOURCE_EXHAUSTED"}}"#;
        assert!(rate_limited(body));
        assert!(!rate_limited(b"{}"));
        assert!(!rate_limited(b"not json"));
    }

    #[test]
    fn config_needs_three_secrets() {
        let mut x: crate::conf::config::XdriveSettings =
            serde_json::from_value(serde_json::json!({
                "service": "google-drive",
                "remoteFolder": "folder1",
                "secrets": ["id", "sec"],
            }))
            .unwrap();
        assert!(GDriveStorage::build(&x).is_err());
        x.secrets = vec!["id".into(), "sec".into(), "refresh".into()];
        assert!(GDriveStorage::build(&x).is_ok());
        x.secrets = vec!["id".into(), "sec".into(), "  ".into()];
        assert!(GDriveStorage::build(&x).is_err());
    }

    #[test]
    fn encode_component_keeps_unreserved_and_escapes_rest() {
        assert_eq!(encode_component("abc-_.~123"), "abc-_.~123");
        assert_eq!(encode_component("a b/c"), "a%20b%2Fc");
        assert_eq!(encode_component("x=1&y=2"), "x%3D1%26y%3D2");
        assert_eq!(encode_component(""), "");
        // 非 ASCII 按 UTF-8 字节逐字节百分号编码（“中” = E4 B8 AD）
        assert_eq!(encode_component("中"), "%E4%B8%AD");
    }

    #[test]
    fn auth_error_message_roundtrips() {
        let msg = auth_error("invalid_grant");
        assert!(msg.contains("invalid_grant"));
        assert!(is_auth_error(&msg));
        assert!(!is_auth_error("network timeout"));
    }

    #[test]
    fn retryable_status_classification() {
        for status in [429u16, 500, 502, 503, 504] {
            assert!(retryable(status), "status {status} 应可重试");
        }
        for status in [200u16, 201, 400, 401, 403, 404, 501] {
            assert!(!retryable(status), "status {status} 不应重试");
        }
    }

    #[test]
    fn split_url_separates_base_and_path() {
        let (base, path) = split_url("https://www.googleapis.com/drive/v3/files").unwrap();
        assert_eq!(base, "https://www.googleapis.com");
        assert_eq!(path, "/drive/v3/files");

        let (base2, path2) = split_url("https://host").unwrap();
        assert_eq!(base2, "https://host");
        assert_eq!(path2, "");

        let (base3, path3) = split_url("http://localhost:8080/a/b").unwrap();
        assert_eq!(base3, "http://localhost:8080");
        assert_eq!(path3, "/a/b");

        assert!(split_url("not-a-url").is_err());
    }

    #[test]
    fn base64_encode_decode_roundtrip() {
        let data = b"hello gdrive";
        let encoded = base64_encode(data);
        assert_eq!(encoded, "aGVsbG8gZ2RyaXZl");
        assert_eq!(base64_decode(&encoded), Some(data.to_vec()));
        assert_eq!(base64_decode("not base64!!!"), None);
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_decode(""), Some(Vec::new()));
    }

    #[test]
    fn rate_limited_other_reasons_and_missing_error() {
        let sharing = br#"{"error":{"errors":[{"reason":"sharingRateLimitExceeded"}]}}"#;
        assert!(rate_limited(sharing));
        let quota = br#"{"error":{"errors":[{"reason":"rateLimitExceeded"}]}}"#;
        assert!(rate_limited(quota));
        assert!(!rate_limited(br#"{"error":{"status":"NOT_FOUND"}}"#));
        assert!(!rate_limited(br#"{"error":{}}"#));
    }
}
