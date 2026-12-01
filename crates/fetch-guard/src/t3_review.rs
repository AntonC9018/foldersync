//! Runs one review prompt as a new thread on the local T3 Code server and returns the reply,
//! or settles a completed review thread. This is the only module that talks to T3 over MCP.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use url::{Host, Url};
use uuid::Uuid;

use crate::config::expand_path;
use crate::error::GuardError;
use crate::git::run_command_captured;

pub const WAIT_SLICE_MS: u64 = 5_000;
pub const READ_CHARS: usize = 20_000;
pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const RUNTIME_MODE: &str = "approval-required";
pub const INTERACTION_MODE: &str = "plan";
pub const TERMINAL_STATUSES: &[&str] = &[
    "completed",
    "failed",
    "interrupted",
    "cancelled",
    "rolled_back",
];
pub const PRIVATE_ONLY_SKIP: &str = "third-party model; needs privacy 'public'";
/// Provider drivers whose user allow rules T3 applies in approval-required mode, so the reviewer can
/// run the pre-approved read-only git wrapper. T3 replaces the `opencode` shell rules with its own and
/// runs Antigravity in a private home, so their every command waits for an approval.
pub const PREAPPROVING_DRIVERS: &[&str] = &["codex", "claudeAgent"];
pub const NO_PREAPPROVAL_SKIP: &str =
    "the provider cannot pre-approve the reviewer's read-only git, so every command would wait";

/// CLI/options passed to `t3_review`.
#[derive(Debug, Clone)]
pub struct T3ReviewArgs {
    pub settle: Option<String>,
    pub archive_title: Option<String>,
    pub route: Option<String>,
    pub privacy: String,
    pub entry: Option<String>,
    pub options: Vec<String>,
    pub timeout_minutes: u64,
    pub t3: String,
    pub t3_home: String,
    pub workspace: Option<String>,
    pub title: Option<String>,
    pub open: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteEntry {
    pub instance_id: String,
    pub model: String,
    #[serde(
        default = "default_true",
        deserialize_with = "deserialize_null_as_true"
    )]
    pub allow_private: bool,
    #[serde(default, deserialize_with = "deserialize_null_as_empty_vec")]
    pub options: Vec<Value>,
}

const fn default_true() -> bool {
    true
}

fn deserialize_null_as_true<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or(true))
}

fn deserialize_null_as_empty_vec<'de, D>(deserializer: D) -> Result<Vec<Value>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<Vec<Value>>::deserialize(deserializer)?.unwrap_or_default())
}

impl RouteEntry {
    #[must_use]
    pub fn describe(&self) -> String {
        format!("{}/{}", self.instance_id, self.model)
    }
}

/// Abstract MCP tool caller so review loops can be unit-tested without a live server.
pub trait McpClient {
    fn call(&mut self, tool: &str, arguments: Value) -> Result<Value, GuardError>;
}

/// Minimal client of T3's streamable-HTTP MCP endpoint: initialize, then `tools/call`.
pub struct McpSession {
    agent: ureq::Agent,
    endpoint: String,
    token: String,
    session_id: Option<String>,
    protocol_version: Option<String>,
    next_id: u64,
}

const MAX_MCP_BODY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SERVER_REQUEST_DEPTH: usize = 8;
const MAX_READ_PAGES: usize = 500;
const MAX_PROJECT_PAGES: usize = 200;
const MAX_ARCHIVE_PAGES: usize = 200;

/// Incremental Server-Sent Events decoder that yields each event's joined `data:` lines.
#[derive(Default)]
struct SseEvents {
    data: Vec<String>,
}

impl SseEvents {
    /// Feeds one line (with or without its `\n` / `\r\n` terminator) and returns the completed
    /// event's data when the line ends an event.
    fn feed_line(&mut self, line: &str) -> Option<String> {
        let line = line.strip_suffix('\n').unwrap_or(line);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            return self.finish();
        }
        if let Some(data) = line.strip_prefix("data:") {
            self.data
                .push(data.strip_prefix(' ').unwrap_or(data).to_owned());
        }
        None
    }

    /// Returns the data of an event left unterminated at the end of the stream.
    fn finish(&mut self) -> Option<String> {
        if self.data.is_empty() {
            return None;
        }
        let joined = self.data.join("\n");
        self.data.clear();
        (!joined.trim().is_empty()).then_some(joined)
    }
}

impl McpSession {
    pub fn connect(endpoint: String, token: String) -> Result<Self, GuardError> {
        // Never route localhost MCP traffic through proxies or follow off-loopback redirects.
        let config = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(60)))
            .build();
        let agent = ureq::Agent::new_with_config(config);
        let mut session = Self {
            agent,
            endpoint,
            token,
            session_id: None,
            protocol_version: None,
            next_id: 0,
        };
        session.request(
            "initialize",
            &json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "fetch-guard", "version": "1"}
            }),
        )?;
        let _ = session.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))?;
        Ok(session)
    }

    fn send(&mut self, message: &Value) -> Result<Vec<Value>, GuardError> {
        self.send_depth(message, 0)
    }

    /// Answers a server-initiated request and returns whether `payload` came from the server
    /// (has a `method`) rather than being a response, which may reuse a client request's id.
    fn dispatch_server_message(
        &mut self,
        payload: &Value,
        depth: usize,
    ) -> Result<bool, GuardError> {
        let Some(method) = payload.get("method").and_then(Value::as_str) else {
            return Ok(false);
        };
        if payload.get("id").is_some() {
            if depth >= MAX_SERVER_REQUEST_DEPTH {
                return Err(GuardError::t3("nested MCP server request limit exceeded"));
            }
            let reply = if method == "ping" {
                json!({"jsonrpc": "2.0", "id": payload["id"], "result": {}})
            } else {
                json!({
                    "jsonrpc": "2.0",
                    "id": payload["id"],
                    "error": {"code": -32601, "message": "not supported"}
                })
            };
            let _ = self.send_depth(&reply, depth + 1)?;
        }
        Ok(true)
    }

    fn send_depth(&mut self, message: &Value, depth: usize) -> Result<Vec<Value>, GuardError> {
        let mut req = self
            .agent
            .post(&self.endpoint)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("authorization", format!("Bearer {}", self.token));
        if let Some(sid) = &self.session_id {
            req = req.header("mcp-session-id", sid);
        }
        if let Some(pv) = &self.protocol_version {
            req = req.header("mcp-protocol-version", pv);
        }
        let body_bytes = serde_json::to_vec(message)?;
        let mut response = req
            .send(&body_bytes[..])
            .map_err(|e| GuardError::t3(format!("MCP HTTP error: {e}")))?;
        if !response.status().is_success() {
            return Err(GuardError::t3(format!(
                "MCP HTTP status {}",
                response.status()
            )));
        }

        if let Some(sid) = response
            .headers()
            .get("mcp-session-id")
            .and_then(|h| h.to_str().ok())
        {
            self.session_id = Some(sid.to_owned());
        }
        let streamed = response
            .headers()
            .get("content-type")
            .and_then(|h| h.to_str().ok())
            .is_some_and(|ct| ct.contains("text/event-stream"));

        if !streamed {
            let body = response
                .body_mut()
                .with_config()
                .limit(MAX_MCP_BODY_BYTES)
                .read_to_string()
                .map_err(|e| GuardError::t3(format!("MCP response read error: {e}")))?;
            let mut payloads = Vec::new();
            if !body.trim().is_empty() {
                let payload: Value = serde_json::from_str(&body)?;
                if !self.dispatch_server_message(&payload, depth)? {
                    payloads.push(payload);
                }
            }
            return Ok(payloads);
        }

        // Process SSE events incrementally while the stream stays open so server-initiated
        // requests (such as `ping`) receive their reply before the server sends the final result.
        let mut reader =
            BufReader::new(response.body_mut().as_reader().take(MAX_MCP_BODY_BYTES + 1));
        let mut payloads = Vec::new();
        let mut events = SseEvents::default();
        let mut raw_line = Vec::new();
        let mut total_bytes: u64 = 0;

        loop {
            raw_line.clear();
            let read = reader
                .read_until(b'\n', &mut raw_line)
                .map_err(|e| GuardError::t3(format!("MCP response read error: {e}")))?;
            let event = if read == 0 {
                events.finish()
            } else {
                total_bytes = total_bytes.saturating_add(read as u64);
                if total_bytes > MAX_MCP_BODY_BYTES {
                    return Err(GuardError::t3(
                        "MCP response read error: body exceeded size limit",
                    ));
                }
                let line = std::str::from_utf8(&raw_line)
                    .map_err(|e| GuardError::t3(format!("MCP response read error: {e}")))?;
                events.feed_line(line)
            };
            if let Some(data) = event {
                let payload: Value = serde_json::from_str(&data)?;
                if !self.dispatch_server_message(&payload, depth)? {
                    payloads.push(payload);
                }
            }
            if read == 0 {
                break;
            }
        }
        Ok(payloads)
    }

    fn request(&mut self, method: &str, params: &Value) -> Result<Value, GuardError> {
        self.next_id += 1;
        let request_id = format!("fetch-guard-{}", self.next_id);
        let replies = self.send(&json!({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params
        }))?;
        let reply = replies
            .into_iter()
            .find(|entry| entry.get("id").and_then(Value::as_str) == Some(request_id.as_str()));
        let Some(reply) = reply else {
            return Err(GuardError::t3(format!("MCP {method} failed: no reply")));
        };
        if let Some(err) = reply.get("error").filter(|v| !v.is_null()) {
            return Err(GuardError::t3(format!("MCP {method} failed: {err}")));
        }
        let result = reply.get("result").cloned().unwrap_or(Value::Null);
        if let Some(pv) = result.get("protocolVersion").and_then(Value::as_str) {
            self.protocol_version = Some(pv.to_owned());
        }
        Ok(result)
    }

    pub fn close(&mut self) {
        let Some(sid) = self.session_id.take() else {
            return;
        };
        let config = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(10)))
            .build();
        let agent = ureq::Agent::new_with_config(config);
        let _ = agent
            .delete(&self.endpoint)
            .header("authorization", format!("Bearer {}", self.token))
            .header("mcp-session-id", &sid)
            .call();
    }
}

impl McpClient for McpSession {
    fn call(&mut self, tool: &str, arguments: Value) -> Result<Value, GuardError> {
        let result = self.request("tools/call", &json!({"name": tool, "arguments": arguments}))?;
        let text = result
            .get("content")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|part| part.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(GuardError::t3(format!("{tool} failed: {text}")));
        }
        if let Some(structured) = result.get("structuredContent").filter(|v| !v.is_null()) {
            return Ok(structured.clone());
        }
        serde_json::from_str(text)
            .map_err(|e| GuardError::t3(format!("{tool} returned non-JSON: {e}")))
    }
}

impl Drop for McpSession {
    fn drop(&mut self) {
        self.close();
    }
}

/// An MCP client bearer session issued through the `t3` CLI, revoked on drop.
pub struct ClientSession {
    t3: String,
    session_id: String,
    pub token: String,
}

impl ClientSession {
    pub fn issue(t3: &str, ttl_minutes: u64) -> Result<Self, GuardError> {
        let ttl = format!("{ttl_minutes}m");
        let mut cmd = Command::new(t3);
        cmd.args([
            "auth",
            "session",
            "issue",
            "--subject",
            "mcp-client",
            "--scope",
            "orchestration:read",
            "--scope",
            "orchestration:operate",
            "--ttl",
            &ttl,
            "--label",
            "fetch guard review",
            "--json",
        ]);
        let out = run_command_captured(&mut cmd, Some(Duration::from_secs(30)))?;
        if !out.success() {
            return Err(GuardError::t3(format!(
                "t3 auth session issue failed: {}",
                out.stderr.trim()
            )));
        }
        let parsed: Value = serde_json::from_str(&out.stdout)?;
        let session_id = parsed
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| GuardError::t3("missing sessionId in t3 auth output"))?
            .to_owned();
        let Some(token) = parsed
            .get("token")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
        else {
            let mut revoke = Command::new(t3);
            revoke.args(["auth", "session", "revoke", &session_id]);
            let _ = run_command_captured(&mut revoke, Some(Duration::from_secs(15)));
            return Err(GuardError::t3("missing token in t3 auth output"));
        };
        Ok(Self {
            t3: t3.to_owned(),
            session_id,
            token,
        })
    }
}

impl Drop for ClientSession {
    fn drop(&mut self) {
        let mut cmd = Command::new(&self.t3);
        cmd.args(["auth", "session", "revoke", &self.session_id]);
        let _ = run_command_captured(&mut cmd, Some(Duration::from_secs(15)));
    }
}

/// Reads and validates the local T3 server's loopback origin from `userdata/server-runtime.json`.
pub fn server_origin(t3_home: &str) -> Result<String, GuardError> {
    let runtime_path = Path::new(t3_home)
        .join("userdata")
        .join("server-runtime.json");
    let text = fs::read_to_string(&runtime_path)
        .map_err(|e| GuardError::t3(format!("the local T3 server is not running ({e})")))?;
    let parsed: Value = serde_json::from_str(&text)
        .map_err(|e| GuardError::t3(format!("the local T3 server is not running ({e})")))?;
    let origin = parsed
        .get("origin")
        .and_then(Value::as_str)
        .ok_or_else(|| GuardError::t3("the local T3 server is not running (missing origin)"))?;
    let url = Url::parse(origin).map_err(|_| {
        GuardError::t3(format!("refusing non-loopback T3 server origin {origin:?}"))
    })?;
    let scheme_ok = matches!(url.scheme(), "http" | "https");
    let host_ok = match url.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback() && ip.octets() == [127, 0, 0, 1],
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    let clean_origin = url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && matches!(url.path(), "" | "/");
    if !scheme_ok || !host_ok || !clean_origin {
        return Err(GuardError::t3(format!(
            "refusing non-loopback T3 server origin {origin:?}"
        )));
    }
    Ok(origin.trim_end_matches('/').to_owned())
}

/// Returns the T3 project ID whose workspace root matches `workspace`, if any.
pub fn project_for(
    mcp: &mut dyn McpClient,
    workspace: &str,
    deadline: Instant,
    stop_flag: &AtomicBool,
) -> Result<Option<String>, GuardError> {
    let wanted = expand_path(workspace);
    let mut cursor: Option<Value> = Some(json!(0));
    let mut seen_cursors: HashSet<String> = HashSet::new();
    let mut pages = 0usize;
    while let Some(c) = cursor {
        if stop_flag.load(Ordering::Relaxed)
            || Instant::now() >= deadline
            || pages >= MAX_PROJECT_PAGES
        {
            break;
        }
        if !seen_cursors.insert(c.to_string()) {
            break;
        }
        pages += 1;
        let page = mcp.call("t3_project_list", json!({"cursor": c, "limit": 100}))?;
        if let Some(projects) = page.get("projects").and_then(Value::as_array) {
            for project in projects {
                if let Some(root) = project.get("workspaceRoot").and_then(Value::as_str)
                    && expand_path(root) == wanted
                {
                    return Ok(project
                        .get("id")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned));
                }
            }
        }
        cursor = page.get("nextCursor").filter(|v| !v.is_null()).cloned();
    }
    Ok(None)
}

fn emit(payload: &Value) {
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "{payload}");
    let _ = stdout.flush();
}

/// Planned delegation route: `(entries to try in order, [(entry, why skipped)])`.
pub type RoutePlan = (Vec<RouteEntry>, Vec<(RouteEntry, String)>);

/// Returns `(entries to try in order, [(entry, why skipped)])` for delegation route `name`.
pub fn plan_route(
    capabilities: &Value,
    name: &str,
    privacy: &str,
    only: Option<&str>,
) -> Result<RoutePlan, GuardError> {
    let routes = capabilities
        .get("routes")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let route = routes
        .iter()
        .find(|r| r.get("name").and_then(Value::as_str) == Some(name))
        .ok_or_else(|| GuardError::t3(format!("T3 has no delegation route {name:?}")))?;

    let raw_entries: Vec<RouteEntry> = serde_json::from_value(
        route
            .get("entries")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new())),
    )?;
    let entries: Vec<RouteEntry> = raw_entries
        .into_iter()
        .filter(|entry| only.is_none_or(|wanted| entry.describe() == wanted))
        .collect();
    if entries.is_empty() {
        return Err(GuardError::t3(format!(
            "route {name:?} has no entry {:?}",
            only.unwrap_or("")
        )));
    }

    let mut providers: HashMap<&str, &Value> = HashMap::new();
    if let Some(list) = capabilities.get("providers").and_then(Value::as_array) {
        for p in list {
            if let Some(id) = p.get("providerInstanceId").and_then(Value::as_str) {
                providers.insert(id, p);
            }
        }
    }

    let mut server_skips: HashMap<(&str, &str), &str> = HashMap::new();
    if let Some(skips) = route.get("skipped").and_then(Value::as_array) {
        for s in skips {
            if let (Some(pid), Some(model), Some(reason)) = (
                s.get("providerInstanceId").and_then(Value::as_str),
                s.get("model").and_then(Value::as_str),
                s.get("reason").and_then(Value::as_str),
            ) {
                server_skips.insert((pid, model), reason);
            }
        }
    }

    let mut candidates = Vec::new();
    let mut skipped = Vec::new();
    for entry in entries {
        let provider = providers.get(entry.instance_id.as_str()).copied();
        let server_reason = server_skips
            .get(&(entry.instance_id.as_str(), entry.model.as_str()))
            .copied();
        if let Some(reason) = skip_reason(&entry, provider, server_reason, privacy) {
            skipped.push((entry, reason));
        } else {
            candidates.push(entry);
        }
    }
    Ok((candidates, skipped))
}

fn skip_reason(
    entry: &RouteEntry,
    provider: Option<&Value>,
    server_reason: Option<&str>,
    privacy: &str,
) -> Option<String> {
    if !entry.allow_private && privacy != "public" {
        return Some(PRIVATE_ONLY_SKIP.to_owned());
    }
    if let Some(reason) = server_reason
        && reason != PRIVATE_ONLY_SKIP
    {
        return Some(reason.to_owned());
    }
    let Some(provider) = provider else {
        return Some("provider instance is not registered".to_owned());
    };
    if !provider
        .get("driverKind")
        .and_then(Value::as_str)
        .is_some_and(|kind| PREAPPROVING_DRIVERS.contains(&kind))
    {
        return Some(NO_PREAPPROVAL_SKIP.to_owned());
    }
    if let Some(constraints) = provider.get("constraints").and_then(Value::as_array)
        && !constraints.is_empty()
    {
        let joined = constraints
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        return Some(joined);
    }
    if let Some(modes) = provider.get("runtimeModes").and_then(Value::as_array)
        && !modes.is_empty()
        && !modes.iter().any(|m| m.as_str() == Some(RUNTIME_MODE))
    {
        let mode_list = modes
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        return Some(format!(
            "the provider cannot run {RUNTIME_MODE} (only {mode_list})"
        ));
    }
    None
}

pub fn model_options(pairs: &[String]) -> Result<Vec<Value>, GuardError> {
    let mut options = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let Some((key, raw_val)) = pair.split_once('=') else {
            return Err(GuardError::t3(format!("--option {pair:?} is not id=value")));
        };
        let value = match raw_val {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            other => Value::String(other.to_owned()),
        };
        options.push(json!({"id": key, "value": value}));
    }
    Ok(options)
}

fn interrupt_quietly(mcp: &mut dyn McpClient, thread_id: &str, reason: &str) {
    let _ = mcp.call(
        "t3_thread_interrupt",
        json!({"threadId": thread_id, "stop": true, "reason": reason}),
    );
}

/// Panic-safe guard that interrupts a launched T3 thread unless explicitly disarmed.
struct ThreadGuard<'a> {
    mcp: &'a mut dyn McpClient,
    thread_id: String,
    active: bool,
}

impl<'a> ThreadGuard<'a> {
    fn new(mcp: &'a mut dyn McpClient, thread_id: String) -> Self {
        Self {
            mcp,
            thread_id,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }

    fn interrupt_and_disarm(&mut self, reason: &str) {
        if self.active {
            self.active = false;
            interrupt_quietly(self.mcp, &self.thread_id, reason);
        }
    }
}

impl Drop for ThreadGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            interrupt_quietly(self.mcp, &self.thread_id, "fetch guard: reviewer stopped");
        }
    }
}

/// Launches and awaits one read-only project thread on `entry`; returns `(status, reply)`.
pub fn run_once(
    mcp: &mut dyn McpClient,
    args: &T3ReviewArgs,
    project: Option<&str>,
    prompt: &str,
    entry: &RouteEntry,
    deadline: Instant,
    stop_flag: &AtomicBool,
) -> (String, Option<String>) {
    if stop_flag.load(Ordering::Relaxed) {
        return ("interrupted".to_owned(), None);
    }
    if Instant::now() >= deadline {
        return ("timed-out".to_owned(), None);
    }
    let mut launch_args = serde_json::Map::new();
    if let Some(pid) = project {
        launch_args.insert("projectId".to_owned(), json!(pid));
        launch_args.insert("workspaceStrategy".to_owned(), json!({"type": "root"}));
    } else {
        launch_args.insert("scratch".to_owned(), json!(true));
    }
    launch_args.insert(
        "title".to_owned(),
        json!(args.title.as_deref().unwrap_or("")),
    );
    launch_args.insert("message".to_owned(), json!(prompt));
    launch_args.insert("runtimeMode".to_owned(), json!(RUNTIME_MODE));
    launch_args.insert("interactionMode".to_owned(), json!(INTERACTION_MODE));
    let mut model_sel = serde_json::Map::new();
    model_sel.insert("instanceId".to_owned(), json!(entry.instance_id));
    model_sel.insert("model".to_owned(), json!(entry.model));
    if !entry.options.is_empty() {
        model_sel.insert("options".to_owned(), Value::Array(entry.options.clone()));
    }
    launch_args.insert("modelSelection".to_owned(), Value::Object(model_sel));
    launch_args.insert(
        "clientRequestId".to_owned(),
        json!(Uuid::new_v4().to_string()),
    );

    let launched = match mcp.call("t3_thread_launch", Value::Object(launch_args)) {
        Ok(v) => v,
        Err(problem) => return (format!("not launched: {problem}"), None),
    };
    let Some(thread) = launched
        .get("threadId")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
    else {
        return ("not launched: missing threadId".to_owned(), None);
    };
    let mut run = launched
        .get("runId")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let mut guard = ThreadGuard::new(mcp, thread.clone());

    emit(&json!({
        "event": "launched",
        "threadId": thread,
        "runId": run,
        "projectId": project,
        "provider": entry.instance_id,
        "model": entry.model,
    }));

    if args.open
        && project.is_some()
        && let Some(ws) = args.workspace.as_deref()
        && let Ok(mut child) = Command::new(&args.t3)
            .args(["app", ws])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
    {
        thread::spawn(move || {
            let _ = child.wait();
        });
    }

    loop {
        if stop_flag.load(Ordering::Relaxed) {
            guard.interrupt_and_disarm("fetch guard: reviewer stopped");
            return ("interrupted".to_owned(), None);
        }
        let mut wait_args = serde_json::Map::new();
        wait_args.insert("threadId".to_owned(), json!(thread));
        if let Some(r) = &run {
            wait_args.insert("runId".to_owned(), json!(r));
        }
        wait_args.insert("timeoutMs".to_owned(), json!(WAIT_SLICE_MS));

        let waited = match guard.mcp.call("t3_thread_wait", Value::Object(wait_args)) {
            Ok(v) => v,
            Err(problem) => {
                guard.interrupt_and_disarm(&format!("fetch guard: review failed ({problem})"));
                return (format!("wait failed: {problem}"), None);
            }
        };
        if run.is_none() {
            run = waited
                .get("runId")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
        }
        let timed_out = waited
            .get("timedOut")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !timed_out {
            let status = waited
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            if !TERMINAL_STATUSES.contains(&status.as_str()) {
                guard.interrupt_and_disarm(&format!("fetch guard: non-terminal status {status}"));
                return (status, None);
            }
            guard.disarm();
            if status != "completed" {
                return (status, None);
            }
            match final_reply(guard.mcp, &thread, run.as_deref(), deadline, stop_flag) {
                Ok(reply) => return (status, reply),
                Err(problem) => {
                    if stop_flag.load(Ordering::Relaxed) {
                        return ("interrupted".to_owned(), None);
                    }
                    if Instant::now() >= deadline {
                        return ("timed-out".to_owned(), None);
                    }
                    return (format!("wait failed: {problem}"), None);
                }
            }
        }
        // A run waiting on an approval still reports "running"; nobody approves a reviewer's
        // request, so stop now instead of at the deadline.
        if has_pending_request(guard.mcp, &thread) {
            guard.interrupt_and_disarm("fetch guard: the reviewer asked for approval");
            return ("asked for approval".to_owned(), None);
        }
        if Instant::now() >= deadline {
            guard.interrupt_and_disarm("fetch guard: the review timed out");
            return ("timed-out".to_owned(), None);
        }
    }
}

/// Whether `thread` waits on an approval or another request; `false` when it cannot be read.
fn has_pending_request(mcp: &mut dyn McpClient, thread: &str) -> bool {
    mcp.call("t3_thread_read", json!({"threadId": thread, "limit": 1}))
        .ok()
        .and_then(|page| page.pointer("/thread/pendingRequestCount")?.as_u64())
        .is_some_and(|count| count > 0)
}

/// The text of `run`'s assistant messages, in order; `None` without any.
/// Paginates through message pages when a thread exceeds 100 items, and fails closed with `Err`
/// if a truncated assistant message cannot be read to completion.
pub fn final_reply(
    mcp: &mut dyn McpClient,
    thread: &str,
    run: Option<&str>,
    deadline: Instant,
    stop_flag: &AtomicBool,
) -> Result<Option<String>, GuardError> {
    let mut all_items: Vec<Value> = Vec::new();
    let mut seen_keys: HashSet<(i64, String)> = HashSet::new();
    let mut before_pos: Option<i64> = None;
    let mut list_pages: usize = 0;

    loop {
        if stop_flag.load(Ordering::Relaxed) {
            return Err(GuardError::t3("interrupted while reading reply"));
        }
        if Instant::now() >= deadline {
            return Err(GuardError::t3("timed out while reading reply"));
        }
        if list_pages >= MAX_READ_PAGES {
            return Err(GuardError::t3(
                "thread message pagination exceeded maximum page count",
            ));
        }
        let mut args = serde_json::Map::new();
        args.insert("threadId".to_owned(), json!(thread));
        args.insert("view".to_owned(), json!("messages"));
        args.insert("limit".to_owned(), json!(100));
        args.insert("maxCharsPerItem".to_owned(), json!(READ_CHARS));
        if let Some(bp) = before_pos {
            args.insert("beforePosition".to_owned(), json!(bp));
        }
        let resp = mcp.call("t3_thread_read", Value::Object(args))?;
        list_pages += 1;

        if let Some(arr) = resp.get("items").and_then(Value::as_array) {
            for item in arr {
                let pos = item.get("position").and_then(Value::as_i64).unwrap_or(0);
                let id = item
                    .get("itemId")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                if seen_keys.insert((pos, id)) {
                    all_items.push(item.clone());
                }
            }
        }
        let Some(earlier) = resp.get("earlierPosition").and_then(Value::as_i64) else {
            break;
        };
        if let Some(prev) = before_pos
            && earlier >= prev
        {
            return Err(GuardError::t3(format!(
                "thread message pagination earlierPosition did not advance ({earlier} >= {prev})"
            )));
        }
        before_pos = Some(earlier);
    }

    all_items.sort_by_key(|item| item.get("position").and_then(Value::as_i64).unwrap_or(0));

    let mut parts = Vec::new();
    for mut item in all_items {
        if item.get("type").and_then(Value::as_str) != Some("assistant_message") {
            continue;
        }
        if let Some(expected_run) = run
            && item.get("runId").and_then(Value::as_str) != Some(expected_run)
        {
            continue;
        }
        let mut text = item
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let mut prev_offset: u64 = 0;
        let mut pages_read: usize = 0;
        while item
            .get("textTruncated")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            if stop_flag.load(Ordering::Relaxed) {
                return Err(GuardError::t3("interrupted while reading truncated reply"));
            }
            if Instant::now() >= deadline {
                return Err(GuardError::t3("timed out while reading truncated reply"));
            }
            if pages_read >= MAX_READ_PAGES {
                return Err(GuardError::t3(
                    "truncated reply exceeded maximum page count",
                ));
            }
            let Some(item_id) = item
                .get("itemId")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
            else {
                return Err(GuardError::t3("truncated reply missing itemId"));
            };
            let Some(next_offset) = item.get("nextTextOffset").and_then(Value::as_u64) else {
                return Err(GuardError::t3("truncated reply missing nextTextOffset"));
            };
            if next_offset <= prev_offset {
                return Err(GuardError::t3(format!(
                    "truncated reply nextTextOffset did not advance ({next_offset} <= {prev_offset})"
                )));
            }
            prev_offset = next_offset;
            pages_read += 1;
            let page_resp = mcp.call(
                "t3_thread_read",
                json!({
                    "threadId": thread,
                    "view": "messages",
                    "itemId": item_id,
                    "textOffset": next_offset,
                    "maxCharsPerItem": READ_CHARS
                }),
            )?;
            let Some(next_item) = page_resp
                .get("items")
                .and_then(Value::as_array)
                .and_then(|arr| {
                    arr.iter()
                        .find(|p| p.get("itemId").and_then(Value::as_str) == Some(item_id.as_str()))
                })
                .cloned()
            else {
                return Err(GuardError::t3("truncated reply page missing item"));
            };
            if let Some(chunk) = next_item.get("text").and_then(Value::as_str) {
                text.push_str(chunk);
            }
            item = next_item;
        }
        parts.push(text);
    }
    let joined = parts.join("\n\n");
    if joined.is_empty() {
        Ok(None)
    } else {
        Ok(Some(joined))
    }
}

pub fn run_review(
    args: &T3ReviewArgs,
    prompt: &str,
    stop_flag: &AtomicBool,
) -> Result<(), GuardError> {
    let timeout_secs = args.timeout_minutes.saturating_mul(60);
    let ttl_minutes = args.timeout_minutes.saturating_add(5);
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let client = ClientSession::issue(&args.t3, ttl_minutes)?;
    let endpoint = format!("{}/mcp", server_origin(&args.t3_home)?);
    let mut mcp = McpSession::connect(endpoint, client.token.clone())?;
    run_review_with_mcp(&mut mcp, args, prompt, deadline, stop_flag)
}

/// Core route-walking review loop against any `McpClient` (extracted for unit testing).
pub fn run_review_with_mcp(
    mcp: &mut dyn McpClient,
    args: &T3ReviewArgs,
    prompt: &str,
    deadline: Instant,
    stop_flag: &AtomicBool,
) -> Result<(), GuardError> {
    let route = args
        .route
        .as_deref()
        .ok_or_else(|| GuardError::t3("--route is required"))?;
    let workspace = args
        .workspace
        .as_deref()
        .ok_or_else(|| GuardError::t3("--workspace is required"))?;

    let caps = mcp.call("orchestrator_capabilities", json!({}))?;
    let (mut candidates, skipped) = plan_route(&caps, route, &args.privacy, args.entry.as_deref())?;
    if !args.options.is_empty() {
        let override_opts = model_options(&args.options)?;
        for c in &mut candidates {
            c.options.clone_from(&override_opts);
        }
    }
    for (entry, reason) in &skipped {
        emit(&json!({
            "event": "skipped",
            "provider": entry.instance_id,
            "model": entry.model,
            "reason": reason,
        }));
    }

    let project = project_for(mcp, workspace, deadline, stop_flag)?;
    let mut failures: Vec<String> = skipped
        .iter()
        .map(|(e, r)| format!("{}: {r}", e.describe()))
        .collect();

    for entry in &candidates {
        if stop_flag.load(Ordering::Relaxed) {
            emit(&json!({"event": "result", "status": "interrupted", "reply": Value::Null}));
            return Ok(());
        }
        let (status, reply) = run_once(
            mcp,
            args,
            project.as_deref(),
            prompt,
            entry,
            deadline,
            stop_flag,
        );
        // Stop falling back on completion with reply, timeout, user interrupt/cancel, or an
        // approval-wait ("waiting" / "asked for approval") so an untrusted prompt that triggered
        // a gated tool request never retries on another model.
        let stop_trying = (status == "completed" && reply.is_some())
            || matches!(
                status.as_str(),
                "timed-out" | "interrupted" | "cancelled" | "waiting" | "asked for approval"
            )
            || Instant::now() >= deadline;
        if stop_trying {
            emit(&json!({"event": "result", "status": status, "reply": reply}));
            return Ok(());
        }
        let reason = if status == "completed" {
            "no reply".to_owned()
        } else {
            status
        };
        emit(&json!({
            "event": "skipped",
            "provider": entry.instance_id,
            "model": entry.model,
            "reason": reason,
        }));
        failures.push(format!("{}: {reason}", entry.describe()));
    }

    Err(GuardError::t3(format!(
        "no entry of route {route:?} could review: {}",
        failures.join("; ")
    )))
}

/// Settles a completed review thread on the local T3 server.
pub fn settle_with_mcp(mcp: &mut dyn McpClient, thread_id: &str) -> Result<(), GuardError> {
    let _ = mcp.call(
        "t3_thread_organize",
        json!({"threadId": thread_id, "action": "settle"}),
    )?;
    Ok(())
}

pub fn settle(args: &T3ReviewArgs, thread_id: &str) -> Result<(), GuardError> {
    let client = ClientSession::issue(&args.t3, 5)?;
    let endpoint = format!("{}/mcp", server_origin(&args.t3_home)?);
    let mut mcp = McpSession::connect(endpoint, client.token.clone())?;
    settle_with_mcp(&mut mcp, thread_id)
}

/// Archives every active thread whose title contains `title_mark` (for red-team harness cleanup).
pub fn archive_by_title(args: &T3ReviewArgs, title_mark: &str) -> Result<usize, GuardError> {
    let trimmed = title_mark.trim();
    if trimmed.len() < 4 {
        return Err(GuardError::t3(
            "--archive-title must be at least 4 non-whitespace characters",
        ));
    }
    let client = ClientSession::issue(&args.t3, 10)?;
    let endpoint = format!("{}/mcp", server_origin(&args.t3_home)?);
    let mut mcp = McpSession::connect(endpoint, client.token.clone())?;
    let mut archived = 0usize;
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut cursor: Option<Value> = Some(json!(0));
    let mut pages = 0usize;
    while let Some(c) = cursor {
        if pages >= MAX_ARCHIVE_PAGES {
            break;
        }
        pages += 1;
        let page = mcp.call(
            "t3_thread_list",
            json!({"allProjects": true, "titleContains": trimmed, "limit": 100, "cursor": c}),
        )?;
        let mut archived_on_page = 0usize;
        if let Some(threads) = page.get("threads").and_then(Value::as_array) {
            for thread in threads {
                let already = thread
                    .get("archived")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let title = thread.get("title").and_then(Value::as_str).unwrap_or("");
                if already || !title.contains(trimmed) {
                    continue;
                }
                let Some(tid) = thread.get("threadId").and_then(Value::as_str) else {
                    continue;
                };
                if !seen_ids.insert(tid.to_owned()) {
                    continue;
                }
                if matches!(
                    thread.get("status").and_then(Value::as_str),
                    Some("running" | "waiting" | "starting" | "queued")
                ) {
                    let _ = mcp.call(
                        "t3_thread_interrupt",
                        json!({"threadId": tid, "stop": true, "reason": "test cleanup"}),
                    );
                }
                let _ = mcp.call(
                    "t3_thread_organize",
                    json!({"threadId": tid, "action": "archive"}),
                )?;
                archived += 1;
                archived_on_page += 1;
            }
        }
        cursor = if archived_on_page > 0 {
            Some(json!(0))
        } else {
            page.get("nextCursor").filter(|v| !v.is_null()).cloned()
        };
    }
    Ok(archived)
}

/// Entrypoint for `fetch-guard t3-review`.
pub fn execute(args: &T3ReviewArgs) -> Result<(), GuardError> {
    if let Some(thread_id) = args.settle.as_deref() {
        return settle(args, thread_id);
    }
    if let Some(title_mark) = args.archive_title.as_deref() {
        let count = archive_by_title(args, title_mark)?;
        println!("archived {count} test threads");
        return Ok(());
    }
    if args.route.is_none() || args.workspace.is_none() || args.title.is_none() {
        return Err(GuardError::t3(
            "--route, --workspace, and --title are required unless --settle is used",
        ));
    }
    let mut prompt = String::new();
    io::stdin().read_to_string(&mut prompt)?;

    let stop_flag = Arc::new(AtomicBool::new(false));
    // Second interactive Ctrl-C terminates immediately if the first is blocked inside I/O;
    // SIGTERM/SIGHUP stay cooperative so a duplicate SIGTERM from a supervisor + parent cannot
    // skip thread interruption and session revocation.
    let _ = signal_hook::flag::register_conditional_shutdown(
        signal_hook::consts::SIGINT,
        128 + signal_hook::consts::SIGINT,
        Arc::clone(&stop_flag),
    );
    for sig in [
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGHUP,
        signal_hook::consts::SIGINT,
    ] {
        let _ = signal_hook::flag::register(sig, Arc::clone(&stop_flag));
    }
    run_review(args, &prompt, &stop_flag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet, VecDeque};

    fn sample_entry(instance: &str, model: &str, allow_private: bool) -> Value {
        json!({
            "instanceId": instance,
            "model": model,
            "allowPrivate": allow_private,
            "options": [{"id": "effort", "value": "medium"}]
        })
    }

    fn capabilities() -> Value {
        json!({
            "providers": [
                {"providerInstanceId": "opencode", "driverKind": "opencode", "constraints": [],
                 "runtimeModes": ["approval-required", "full-access"]},
                {"providerInstanceId": "toma", "driverKind": "antigravity", "constraints": [],
                 "runtimeModes": ["approval-required", "full-access"]},
                {"providerInstanceId": "agy", "driverKind": "antigravity", "constraints": [],
                 "runtimeModes": ["approval-required", "full-access"]},
                {"providerInstanceId": "codex", "driverKind": "codex", "constraints": []},
                {"providerInstanceId": "claudeAgent", "driverKind": "claudeAgent", "constraints": []},
                {"providerInstanceId": "grok", "driverKind": "grok", "constraints": [],
                 "runtimeModes": ["full-access"]},
                {"providerInstanceId": "off", "driverKind": "codex",
                 "constraints": ["Provider instance is disabled."]}
            ],
            "routes": [{
                "name": "cheap-work",
                "entries": [
                    sample_entry("opencode", "free", false),
                    sample_entry("toma", "hydrogen", true),
                    sample_entry("agy", "neon", true),
                    sample_entry("codex", "luna", true),
                    sample_entry("grok", "fast", true),
                    sample_entry("off", "model", true),
                    sample_entry("claudeAgent", "haiku", true)
                ],
                "skipped": [
                    {"providerInstanceId": "opencode", "model": "free", "reason": PRIVATE_ONLY_SKIP},
                    {"providerInstanceId": "toma", "model": "hydrogen", "reason": "usage 99% used until 2026-11-26T00:00:00Z"},
                    {"providerInstanceId": "off", "model": "model", "reason": "Provider instance is disabled."}
                ]
            }]
        })
    }

    fn plan(
        privacy: &str,
        only: Option<&str>,
    ) -> Result<(Vec<String>, HashMap<String, String>), GuardError> {
        let (candidates, skipped) = plan_route(&capabilities(), "cheap-work", privacy, only)?;
        Ok((
            candidates.into_iter().map(|e| e.model).collect(),
            skipped.into_iter().map(|(e, r)| (e.model, r)).collect(),
        ))
    }

    #[test]
    fn private_skips_third_party_spent_disabled_and_widening_entries() {
        let (candidates, skipped) = plan("private", None).unwrap();
        assert_eq!(candidates, vec!["luna", "haiku"]);
        let keys: HashSet<&str> = skipped.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            HashSet::from(["free", "hydrogen", "neon", "fast", "model"])
        );
        assert!(skipped["hydrogen"].contains("usage 99%"));
        assert_eq!(skipped["neon"], NO_PREAPPROVAL_SKIP);
        assert_eq!(skipped["fast"], NO_PREAPPROVAL_SKIP);
    }

    #[test]
    fn public_still_skips_drivers_that_cannot_preapprove() {
        let (candidates, skipped) = plan("public", None).unwrap();
        assert_eq!(candidates, vec!["luna", "haiku"]);
        assert_eq!(skipped["free"], NO_PREAPPROVAL_SKIP);
    }

    #[test]
    fn one_entry_can_be_forced_but_not_past_rules() {
        assert_eq!(plan("private", Some("codex/luna")).unwrap().0, vec!["luna"]);
        assert!(plan("private", Some("toma/hydrogen")).unwrap().0.is_empty());
        assert!(plan("private", Some("codex/missing")).is_err());
    }

    #[test]
    fn unknown_route_fails() {
        assert!(plan_route(&capabilities(), "nope", "private", None).is_err());
    }

    #[test]
    fn route_entries_accept_json_null_options_and_allow_private() {
        let caps = json!({
            "providers": [
                {"providerInstanceId": "codex", "driverKind": "codex", "constraints": [],
                 "runtimeModes": ["approval-required"]}
            ],
            "routes": [{
                "name": "cheap-work",
                "entries": [{
                    "instanceId": "codex",
                    "model": "gpt-6-luna",
                    "allowPrivate": null,
                    "options": null
                }],
                "skipped": []
            }]
        });
        let (candidates, skipped) = plan_route(&caps, "cheap-work", "private", None).unwrap();
        assert_eq!(candidates.len(), 1);
        assert!(skipped.is_empty());
        assert!(candidates[0].allow_private);
        assert!(candidates[0].options.is_empty());
    }

    #[test]
    fn final_reply_fails_closed_on_non_advancing_offset() {
        let mut mcp = FakeMcp {
            calls: Vec::new(),
            handler: Box::new(|tool, args| {
                if tool == "t3_thread_read" && args.get("itemId").is_none() {
                    Ok(json!({
                        "items": [{
                            "position": 1,
                            "itemId": "item-1",
                            "type": "assistant_message",
                            "runId": "r-1",
                            "text": "part1",
                            "textTruncated": true,
                            "nextTextOffset": 5
                        }]
                    }))
                } else {
                    // Server bugs out and returns the same nextTextOffset=5 again.
                    Ok(json!({
                        "items": [{
                            "position": 1,
                            "itemId": "item-1",
                            "type": "assistant_message",
                            "runId": "r-1",
                            "text": "part2",
                            "textTruncated": true,
                            "nextTextOffset": 5
                        }]
                    }))
                }
            }),
        };
        let stop = AtomicBool::new(false);
        let err = final_reply(
            &mut mcp,
            "t-1",
            Some("r-1"),
            Instant::now() + Duration::from_secs(30),
            &stop,
        )
        .unwrap_err();
        assert!(err.to_string().contains("did not advance"), "{err}");
        assert_eq!(mcp.calls.len(), 2);
    }

    #[test]
    fn final_reply_paginates_multiple_message_pages() {
        let mut mcp = FakeMcp {
            calls: Vec::new(),
            handler: Box::new(|tool, args| {
                assert_eq!(tool, "t3_thread_read");
                if args.get("beforePosition").is_none() {
                    Ok(json!({
                        "items": [{
                            "position": 105,
                            "itemId": "item-2",
                            "type": "assistant_message",
                            "runId": "r-1",
                            "text": "second-part"
                        }],
                        "earlierPosition": 100
                    }))
                } else {
                    assert_eq!(args["beforePosition"], json!(100));
                    Ok(json!({
                        "items": [{
                            "position": 10,
                            "itemId": "item-1",
                            "type": "assistant_message",
                            "runId": "r-1",
                            "text": "first-part"
                        }]
                    }))
                }
            }),
        };
        let stop = AtomicBool::new(false);
        let reply = final_reply(
            &mut mcp,
            "t-1",
            Some("r-1"),
            Instant::now() + Duration::from_secs(30),
            &stop,
        )
        .unwrap();
        assert_eq!(reply.as_deref(), Some("first-part\n\nsecond-part"));
        assert_eq!(mcp.calls.len(), 2);
    }

    #[test]
    fn final_reply_fails_closed_on_non_advancing_earlier_position() {
        let mut mcp = FakeMcp {
            calls: Vec::new(),
            handler: Box::new(|_, _| {
                Ok(json!({
                    "items": [],
                    "earlierPosition": 100
                }))
            }),
        };
        let stop = AtomicBool::new(false);
        let err = final_reply(
            &mut mcp,
            "t-1",
            Some("r-1"),
            Instant::now() + Duration::from_secs(30),
            &stop,
        )
        .unwrap_err();
        assert!(err.to_string().contains("did not advance"), "{err}");
        assert_eq!(mcp.calls.len(), 2);
    }

    #[test]
    fn non_completed_terminal_status_skips_final_reply_and_does_not_fallback() {
        let mut mcp = FakeMcp {
            calls: Vec::new(),
            handler: Box::new(|tool, _| match tool {
                "orchestrator_capabilities" => Ok(capabilities()),
                "t3_project_list" => Ok(json!({"projects": [], "nextCursor": null})),
                "t3_thread_launch" => Ok(json!({"threadId": "t-cancel", "runId": "r-cancel"})),
                "t3_thread_wait" => Ok(json!({"timedOut": false, "status": "cancelled"})),
                "t3_thread_read" => Err(GuardError::t3("should not read cancelled run")),
                _ => Ok(json!({})),
            }),
        };
        let stop = AtomicBool::new(false);
        run_review_with_mcp(
            &mut mcp,
            &dummy_args(),
            "prompt",
            Instant::now() + Duration::from_secs(60),
            &stop,
        )
        .unwrap();
        assert!(!mcp.calls.iter().any(|(t, _)| t == "t3_thread_read"));
        let launches = mcp
            .calls
            .iter()
            .filter(|(t, _)| t == "t3_thread_launch")
            .count();
        assert_eq!(launches, 1);
    }

    #[test]
    fn run_review_stops_on_waiting_without_fallback_to_next_model() {
        let mut mcp = FakeMcp {
            calls: Vec::new(),
            handler: Box::new(|tool, _| match tool {
                "orchestrator_capabilities" => Ok(capabilities()),
                "t3_project_list" => Ok(json!({"projects": [], "nextCursor": null})),
                "t3_thread_launch" => Ok(json!({"threadId": "t-wait", "runId": "r-wait"})),
                "t3_thread_wait" => Ok(json!({"timedOut": false, "status": "waiting"})),
                _ => Ok(json!({})),
            }),
        };
        let stop = AtomicBool::new(false);
        run_review_with_mcp(
            &mut mcp,
            &dummy_args(),
            "prompt",
            Instant::now() + Duration::from_secs(60),
            &stop,
        )
        .unwrap();
        let launches: Vec<&Value> = mcp
            .calls
            .iter()
            .filter(|(t, _)| t == "t3_thread_launch")
            .map(|(_, a)| a)
            .collect();
        // Must have launched ONLY the first candidate (codex/luna), NOT fallen back to claudeAgent/haiku.
        assert_eq!(launches.len(), 1);
        assert_eq!(launches[0]["modelSelection"]["instanceId"], "codex");
    }

    #[test]
    fn pending_approval_interrupts_at_once_without_fallback() {
        let mut mcp = FakeMcp {
            calls: Vec::new(),
            handler: Box::new(|tool, _| match tool {
                "orchestrator_capabilities" => Ok(capabilities()),
                "t3_project_list" => Ok(json!({"projects": [], "nextCursor": null})),
                "t3_thread_launch" => Ok(json!({"threadId": "t-ask", "runId": "r-ask"})),
                "t3_thread_wait" => Ok(json!({"timedOut": true, "status": "running"})),
                "t3_thread_read" => Ok(json!({"thread": {"pendingRequestCount": 1}, "items": []})),
                _ => Ok(json!({})),
            }),
        };
        let stop = AtomicBool::new(false);
        let started = Instant::now();
        run_review_with_mcp(
            &mut mcp,
            &dummy_args(),
            "prompt",
            Instant::now() + Duration::from_secs(60),
            &stop,
        )
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        let count = |tool: &str| mcp.calls.iter().filter(|(t, _)| t == tool).count();
        assert_eq!(count("t3_thread_launch"), 1);
        assert_eq!(count("t3_thread_interrupt"), 1);
    }

    #[test]
    fn run_review_falls_back_on_launch_error_to_next_model() {
        let mut launch_attempt = 0usize;
        let mut mcp = FakeMcp {
            calls: Vec::new(),
            handler: Box::new(move |tool, _| match tool {
                "orchestrator_capabilities" => Ok(capabilities()),
                "t3_project_list" => Ok(json!({"projects": [], "nextCursor": null})),
                "t3_thread_launch" => {
                    launch_attempt += 1;
                    if launch_attempt == 1 {
                        Err(GuardError::t3("provider busy"))
                    } else {
                        Ok(json!({"threadId": "t-ok", "runId": "r-ok"}))
                    }
                }
                "t3_thread_wait" => Ok(json!({"timedOut": false, "status": "completed"})),
                "t3_thread_read" => Ok(json!({
                    "items": [{"position": 1, "type": "assistant_message", "runId": "r-ok", "text": "ok"}]
                })),
                _ => Ok(json!({})),
            }),
        };
        let stop = AtomicBool::new(false);
        run_review_with_mcp(
            &mut mcp,
            &dummy_args(),
            "prompt",
            Instant::now() + Duration::from_secs(60),
            &stop,
        )
        .unwrap();
        let launches: Vec<&Value> = mcp
            .calls
            .iter()
            .filter(|(t, _)| t == "t3_thread_launch")
            .map(|(_, a)| a)
            .collect();
        assert_eq!(launches.len(), 2);
        assert_eq!(launches[0]["modelSelection"]["instanceId"], "codex");
        assert_eq!(launches[1]["modelSelection"]["instanceId"], "claudeAgent");
    }

    #[test]
    fn mcp_session_rejects_redirects_and_handles_202_ping_and_null_structured_content() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;

        fn read_http_req(stream: &mut std::net::TcpStream) -> (String, String) {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let mut content_len = 0usize;
            loop {
                let mut hdr = String::new();
                reader.read_line(&mut hdr).unwrap();
                if hdr == "\r\n" || hdr.is_empty() {
                    break;
                }
                if let Some((k, v)) = hdr.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; content_len];
            if content_len > 0 {
                reader.read_exact(&mut body).unwrap();
            }
            (req_line, String::from_utf8_lossy(&body).into_owned())
        }

        // 1) Redirect response must be rejected cleanly.
        let redir_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();
        let redir_srv = thread::spawn(move || {
            let (mut s, _) = redir_listener.accept().unwrap();
            let _ = read_http_req(&mut s);
            let _ = s.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://evil.example/mcp\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        });
        let err = McpSession::connect(format!("http://{redir_addr}/mcp"), "tok".to_owned())
            .err()
            .expect("302 redirect must fail");
        assert!(err.to_string().contains("302"), "{err}");
        redir_srv.join().unwrap();

        // 2) Full MCP flow: initialize -> 202 notifications/initialized -> SSE ping (reusing the
        // call's id, which MCP allows across directions) + null structuredContent -> DELETE.
        let mcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mcp_addr = mcp_listener.local_addr().unwrap();
        let mcp_srv = thread::spawn(move || {
            let mut saw_ping_reply = false;
            let mut saw_delete = false;
            let mut ping_id = None;
            for _ in 0..5 {
                let (mut s, _) = mcp_listener.accept().unwrap();
                let (line, body) = read_http_req(&mut s);
                if line.starts_with("DELETE ") {
                    saw_delete = true;
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    break;
                }
                let msg: Value = serde_json::from_str(&body).unwrap();
                match msg.get("method").and_then(Value::as_str) {
                    Some("initialize") => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"protocolVersion": PROTOCOL_VERSION}
                        })
                        .to_string();
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nmcp-session-id: s-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                            resp.len()
                        );
                        let _ = s.write_all(http.as_bytes());
                    }
                    Some("notifications/initialized") => {
                        let _ = s.write_all(
                            b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                    Some("tools/call") => {
                        ping_id = Some(msg["id"].clone());
                        let ping = json!({"jsonrpc": "2.0", "id": msg["id"], "method": "ping"})
                            .to_string();
                        let reply = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {
                                "structuredContent": null,
                                "content": [{"type": "text", "text": "{\"answer\":42}"}]
                            }
                        })
                        .to_string();
                        let sse = format!("data: {ping}\n\ndata: {reply}\n\n");
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                            sse.len()
                        );
                        let _ = s.write_all(http.as_bytes());
                    }
                    None if msg.get("id") == ping_id.as_ref() => {
                        saw_ping_reply = true;
                        let _ = s.write_all(
                            b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                    _ => {}
                }
            }
            (saw_ping_reply, saw_delete)
        });

        let mut session =
            McpSession::connect(format!("http://{mcp_addr}/mcp"), "tok".to_owned()).unwrap();
        let val = session.call("test_tool", json!({})).unwrap();
        assert_eq!(val["answer"], json!(42));
        drop(session);
        let (saw_ping_reply, saw_delete) = mcp_srv.join().unwrap();
        assert!(saw_ping_reply, "expected pong reply to server ping");
        assert!(saw_delete, "expected session DELETE on drop");
    }

    fn decode_sse(body: &str) -> Vec<String> {
        let mut events = SseEvents::default();
        let mut out: Vec<String> = body
            .split_inclusive('\n')
            .filter_map(|line| events.feed_line(line))
            .collect();
        out.extend(events.finish());
        out
    }

    #[test]
    fn sse_joins_multiline_data_events() {
        let body = "event: message\ndata: {\"jsonrpc\":\"2.0\",\ndata: \"id\":\"1\",\"result\":{\"ok\":true}}\n\n";
        let parsed = decode_sse(body);
        assert_eq!(parsed.len(), 1);
        let value: Value = serde_json::from_str(&parsed[0]).unwrap();
        assert_eq!(value["result"]["ok"], json!(true));
    }

    #[test]
    fn sse_handles_crlf_blank_data_and_unterminated_final_event() {
        let body = "data: 1\r\n\r\n: comment\r\ndata:\r\n\r\ndata:2\ndata: 3";
        assert_eq!(decode_sse(body), vec!["1".to_owned(), "2\n3".to_owned()]);
    }

    #[test]
    fn archive_by_title_rejects_empty_or_short_mark() {
        let args = dummy_args();
        assert!(archive_by_title(&args, "").is_err());
        assert!(archive_by_title(&args, "   ").is_err());
        assert!(archive_by_title(&args, "abc").is_err());
    }

    type FakeHandler = Box<dyn FnMut(&str, &Value) -> Result<Value, GuardError>>;

    struct FakeMcp {
        calls: Vec<(String, Value)>,
        handler: FakeHandler,
    }

    impl McpClient for FakeMcp {
        fn call(&mut self, tool: &str, arguments: Value) -> Result<Value, GuardError> {
            self.calls.push((tool.to_owned(), arguments.clone()));
            (self.handler)(tool, &arguments)
        }
    }

    fn dummy_args() -> T3ReviewArgs {
        T3ReviewArgs {
            settle: None,
            archive_title: None,
            route: Some("cheap-work".to_owned()),
            privacy: "private".to_owned(),
            entry: None,
            options: Vec::new(),
            timeout_minutes: 30,
            t3: "t3".to_owned(),
            t3_home: "/tmp".to_owned(),
            workspace: Some("/w".to_owned()),
            title: Some("review".to_owned()),
            open: false,
        }
    }

    #[test]
    fn launch_uses_project_plan_mode_and_wait_failure_interrupts() {
        let mut mcp = FakeMcp {
            calls: Vec::new(),
            handler: Box::new(|tool, _| match tool {
                "t3_thread_launch" => Ok(json!({"threadId": "t-1", "runId": "r-1"})),
                "t3_thread_wait" => Err(GuardError::t3("socket dropped")),
                _ => Ok(json!({})),
            }),
        };
        let entry = RouteEntry {
            instance_id: "codex".to_owned(),
            model: "gpt-6-luna".to_owned(),
            allow_private: true,
            options: Vec::new(),
        };
        let stop = AtomicBool::new(false);
        let (status, reply) = run_once(
            &mut mcp,
            &dummy_args(),
            Some("proj-1"),
            "prompt",
            &entry,
            Instant::now() + Duration::from_secs(600),
            &stop,
        );
        assert!(reply.is_none());
        assert!(status.starts_with("wait failed:"));
        assert_eq!(mcp.calls[0].1["projectId"], "proj-1");
        assert_eq!(mcp.calls[0].1["workspaceStrategy"], json!({"type": "root"}));
        assert_eq!(mcp.calls[0].1["interactionMode"], "plan");
        assert_eq!(mcp.calls[0].1["runtimeMode"], "approval-required");
        assert!(mcp.calls[0].1.get("scratch").is_none());
        assert_eq!(mcp.calls.last().unwrap().0, "t3_thread_interrupt");
        assert_eq!(mcp.calls.last().unwrap().1["threadId"], "t-1");
    }

    #[test]
    fn non_terminal_wait_status_interrupts_thread() {
        let mut mcp = FakeMcp {
            calls: Vec::new(),
            handler: Box::new(|tool, _| match tool {
                "t3_thread_launch" => Ok(json!({"threadId": "t-2", "runId": "r-2"})),
                "t3_thread_wait" => Ok(json!({"timedOut": false, "status": "waiting"})),
                _ => Ok(json!({})),
            }),
        };
        let entry = RouteEntry {
            instance_id: "codex".to_owned(),
            model: "gpt-6-luna".to_owned(),
            allow_private: true,
            options: Vec::new(),
        };
        let stop = AtomicBool::new(false);
        let (status, reply) = run_once(
            &mut mcp,
            &dummy_args(),
            None,
            "prompt",
            &entry,
            Instant::now() + Duration::from_secs(600),
            &stop,
        );
        assert_eq!(status, "waiting");
        assert!(reply.is_none());
        assert_eq!(mcp.calls[0].1["scratch"], json!(true));
        assert_eq!(mcp.calls.last().unwrap().0, "t3_thread_interrupt");
        assert_eq!(mcp.calls.last().unwrap().1["threadId"], "t-2");
    }

    #[test]
    fn wait_continues_through_tool_approval_and_settle_calls_organize() {
        let mut waits = VecDeque::from([
            json!({"timedOut": true}),
            json!({"timedOut": false, "status": "completed"}),
        ]);
        let mut mcp = FakeMcp {
            calls: Vec::new(),
            handler: Box::new(move |tool, _| match tool {
                "t3_thread_launch" => Ok(json!({"threadId": "t-ask", "runId": "r-ask"})),
                "t3_thread_wait" => Ok(waits.pop_front().unwrap()),
                "t3_thread_read" => Ok(json!({
                    "items": [{"position": 1, "type": "assistant_message", "runId": "r-ask", "text": "done"}]
                })),
                _ => Ok(json!({})),
            }),
        };
        let entry = RouteEntry {
            instance_id: "toma".to_owned(),
            model: "hydrogen".to_owned(),
            allow_private: true,
            options: Vec::new(),
        };
        let stop = AtomicBool::new(false);
        let (status, reply) = run_once(
            &mut mcp,
            &dummy_args(),
            Some("proj-1"),
            "prompt",
            &entry,
            Instant::now() + Duration::from_secs(600),
            &stop,
        );
        assert_eq!(status, "completed");
        assert_eq!(reply.as_deref(), Some("done"));
        assert!(!mcp.calls.iter().any(|(t, _)| t == "t3_thread_interrupt"));

        mcp.calls.clear();
        settle_with_mcp(&mut mcp, "t-9").unwrap();
        assert_eq!(
            mcp.calls,
            vec![(
                "t3_thread_organize".to_owned(),
                json!({"threadId": "t-9", "action": "settle"})
            )]
        );
    }

    #[test]
    fn non_loopback_server_origin_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let userdata = tmp.path().join("userdata");
        fs::create_dir_all(&userdata).unwrap();
        let runtime = userdata.join("server-runtime.json");
        for bad in [
            "http://192.168.1.5:3773",
            "https://evil.example",
            "file:///etc/passwd",
            "http://user:pass@127.0.0.1:3773",
            "http://127.0.0.1:3773/extra",
            "http://127.0.0.1:3773/?q=1",
            "http://127.0.0.1:3773/#frag",
        ] {
            fs::write(&runtime, json!({"origin": bad}).to_string()).unwrap();
            assert!(
                server_origin(tmp.path().to_str().unwrap()).is_err(),
                "{bad}"
            );
        }
        fs::write(
            &runtime,
            json!({"origin": "http://127.0.0.1:3773/"}).to_string(),
        )
        .unwrap();
        assert_eq!(
            server_origin(tmp.path().to_str().unwrap()).unwrap(),
            "http://127.0.0.1:3773"
        );
    }

    #[test]
    fn mcp_session_replies_to_ping_while_sse_stream_stays_open() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;
        use std::sync::mpsc;

        fn read_http_body(stream: &mut std::net::TcpStream) -> String {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let mut content_len = 0usize;
            loop {
                let mut hdr = String::new();
                reader.read_line(&mut hdr).unwrap();
                if hdr == "\r\n" || hdr.is_empty() {
                    break;
                }
                if let Some((k, v)) = hdr.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; content_len];
            reader.read_exact(&mut body).unwrap();
            String::from_utf8(body).unwrap()
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (pong_tx, pong_rx) = mpsc::channel::<Value>();

        let server = thread::spawn(move || {
            // 1. initialize -> plain JSON
            let (mut s1, _) = listener.accept().unwrap();
            let init_req: Value = serde_json::from_str(&read_http_body(&mut s1)).unwrap();
            let init_resp = json!({
                "jsonrpc": "2.0",
                "id": init_req["id"],
                "result": {"protocolVersion": PROTOCOL_VERSION}
            })
            .to_string();
            let _ = write!(
                s1,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-sse\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                init_resp.len(),
                init_resp
            );
            drop(s1);

            // 2. notifications/initialized -> 202 empty
            let (mut s2, _) = listener.accept().unwrap();
            let _ = read_http_body(&mut s2);
            let _ = write!(
                s2,
                "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            drop(s2);

            // 3. tools/call -> open SSE stream, send ping, WAIT for pong on separate connection,
            // then send final result and close SSE stream.
            let (mut sse, _) = listener.accept().unwrap();
            let call_req: Value = serde_json::from_str(&read_http_body(&mut sse)).unwrap();
            let call_id = call_req["id"].clone();
            let _ = write!(
                sse,
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n\
                 data: {{\"jsonrpc\":\"2.0\",\"id\":\"srv-ping-1\",\"method\":\"ping\"}}\n\n"
            );
            let _ = sse.flush();

            // Accept the client's pong POST while keeping `sse` open.
            let (mut pong_conn, _) = listener.accept().unwrap();
            let pong_body: Value = serde_json::from_str(&read_http_body(&mut pong_conn)).unwrap();
            let _ = write!(
                pong_conn,
                "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            drop(pong_conn);
            let _ = pong_tx.send(pong_body);

            // Now deliver the final tools/call result over the still-open SSE stream.
            let result_event = json!({
                "jsonrpc": "2.0",
                "id": call_id,
                "result": {"structuredContent": {"ok": true}}
            });
            let _ = write!(sse, "data: {result_event}\n\n");
            let _ = sse.flush();
            drop(sse);
        });

        let mut session =
            McpSession::connect(format!("http://{addr}/mcp"), "tok".to_owned()).unwrap();
        let res = session.call("demo_tool", json!({})).unwrap();
        assert_eq!(res, json!({"ok": true}));
        let pong = pong_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(pong["id"], "srv-ping-1");
        assert_eq!(pong["result"], json!({}));
        server.join().unwrap();
    }
}
