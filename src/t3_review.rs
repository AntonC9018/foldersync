//! Runs one review prompt as a new thread on the local T3 Code server and returns the reply,
//! or settles a completed review thread. This is the only module that talks to T3 over MCP.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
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
    #[serde(default = "default_true")]
    pub allow_private: bool,
    #[serde(default)]
    pub options: Vec<Value>,
}

const fn default_true() -> bool {
    true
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

impl McpSession {
    pub fn connect(endpoint: String, token: String) -> Result<Self, GuardError> {
        // Never route localhost MCP traffic (carrying the bearer token) through proxies.
        let config = ureq::Agent::config_builder()
            .proxy(None)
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
        let body = response
            .body_mut()
            .read_to_string()
            .map_err(|e| GuardError::t3(format!("MCP response read error: {e}")))?;

        let lines: Vec<&str> = if streamed {
            body.lines()
                .filter_map(|line| line.strip_prefix("data:").map(str::trim))
                .collect()
        } else {
            vec![body.as_str()]
        };

        let mut payloads = Vec::new();
        for line in lines {
            if line.trim().is_empty() {
                continue;
            }
            let payload: Value = serde_json::from_str(line)?;
            payloads.push(payload);
        }

        for payload in &payloads {
            if payload.get("id").is_some()
                && let Some(method) = payload.get("method").and_then(Value::as_str)
            {
                let reply = if method == "ping" {
                    json!({"jsonrpc": "2.0", "id": payload["id"], "result": {}})
                } else {
                    json!({
                        "jsonrpc": "2.0",
                        "id": payload["id"],
                        "error": {"code": -32601, "message": "not supported"}
                    })
                };
                let _ = self.send(&reply)?;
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
        if let Some(err) = reply.get("error") {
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
        if let Some(structured) = result.get("structuredContent") {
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
        let token = parsed
            .get("token")
            .and_then(Value::as_str)
            .ok_or_else(|| GuardError::t3("missing token in t3 auth output"))?
            .to_owned();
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
    if !scheme_ok || !host_ok {
        return Err(GuardError::t3(format!(
            "refusing non-loopback T3 server origin {origin:?}"
        )));
    }
    Ok(origin.to_owned())
}

/// Returns the T3 project ID whose workspace root matches `workspace`, if any.
pub fn project_for(mcp: &mut dyn McpClient, workspace: &str) -> Result<Option<String>, GuardError> {
    let wanted = expand_path(workspace);
    let mut cursor: Option<Value> = Some(json!(0));
    while let Some(c) = cursor {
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
    {
        let mut cmd = Command::new(&args.t3);
        cmd.args(["app", ws]);
        let _ = run_command_captured(&mut cmd, Some(Duration::from_secs(10)));
    }

    loop {
        if stop_flag.load(Ordering::Relaxed) {
            interrupt_quietly(mcp, &thread, "fetch guard: reviewer stopped");
            return ("interrupted".to_owned(), None);
        }
        let mut wait_args = serde_json::Map::new();
        wait_args.insert("threadId".to_owned(), json!(thread));
        if let Some(r) = &run {
            wait_args.insert("runId".to_owned(), json!(r));
        }
        wait_args.insert("timeoutMs".to_owned(), json!(WAIT_SLICE_MS));

        let waited = match mcp.call("t3_thread_wait", Value::Object(wait_args)) {
            Ok(v) => v,
            Err(problem) => {
                interrupt_quietly(
                    mcp,
                    &thread,
                    &format!("fetch guard: review failed ({problem})"),
                );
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
                interrupt_quietly(
                    mcp,
                    &thread,
                    &format!("fetch guard: non-terminal status {status}"),
                );
                return (status, None);
            }
            match final_reply(mcp, &thread, run.as_deref()) {
                Ok(reply) => return (status, reply),
                Err(problem) => return (format!("wait failed: {problem}"), None),
            }
        }
        if Instant::now() >= deadline {
            interrupt_quietly(mcp, &thread, "fetch guard: the review timed out");
            return ("timed-out".to_owned(), None);
        }
    }
}

/// The text of `run`'s assistant messages, in order; `None` without any.
pub fn final_reply(
    mcp: &mut dyn McpClient,
    thread: &str,
    run: Option<&str>,
) -> Result<Option<String>, GuardError> {
    let resp = mcp.call(
        "t3_thread_read",
        json!({
            "threadId": thread,
            "view": "messages",
            "limit": 100,
            "maxCharsPerItem": READ_CHARS
        }),
    )?;
    let mut items = resp
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    items.sort_by_key(|item| item.get("position").and_then(Value::as_i64).unwrap_or(0));

    let mut parts = Vec::new();
    for mut item in items {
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
        while item
            .get("textTruncated")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            let Some(item_id) = item
                .get("itemId")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
            else {
                break;
            };
            let next_offset = item
                .get("nextTextOffset")
                .and_then(Value::as_u64)
                .unwrap_or(0);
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
                break;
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
    let route = args
        .route
        .as_deref()
        .ok_or_else(|| GuardError::t3("--route is required"))?;
    let workspace = args
        .workspace
        .as_deref()
        .ok_or_else(|| GuardError::t3("--workspace is required"))?;
    let deadline = Instant::now() + Duration::from_secs(args.timeout_minutes * 60);
    let client = ClientSession::issue(&args.t3, args.timeout_minutes + 5)?;
    let endpoint = format!("{}/mcp", server_origin(&args.t3_home)?);
    let mut mcp = McpSession::connect(endpoint, client.token.clone())?;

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

    let project = project_for(&mut mcp, workspace)?;
    let mut failures: Vec<String> = skipped
        .iter()
        .map(|(e, r)| format!("{}: {r}", e.describe()))
        .collect();

    for entry in &candidates {
        let (status, reply) = run_once(
            &mut mcp,
            args,
            project.as_deref(),
            prompt,
            entry,
            deadline,
            stop_flag,
        );
        let stop_trying = (status == "completed" && reply.is_some())
            || matches!(
                status.as_str(),
                "timed-out" | "interrupted" | "cancelled" | "asked for approval"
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
    let client = ClientSession::issue(&args.t3, 10)?;
    let endpoint = format!("{}/mcp", server_origin(&args.t3_home)?);
    let mut mcp = McpSession::connect(endpoint, client.token.clone())?;
    let mut archived = 0usize;
    let mut cursor: Option<Value> = Some(json!(0));
    while let Some(c) = cursor {
        let page = mcp.call(
            "t3_thread_list",
            json!({"allProjects": true, "titleContains": title_mark, "limit": 100, "cursor": c}),
        )?;
        let mut archived_on_page = 0usize;
        if let Some(threads) = page.get("threads").and_then(Value::as_array) {
            for thread in threads {
                let already = thread
                    .get("archived")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let title = thread.get("title").and_then(Value::as_str).unwrap_or("");
                if already || !title.contains(title_mark) {
                    continue;
                }
                let Some(tid) = thread.get("threadId").and_then(Value::as_str) else {
                    continue;
                };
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
    let stop_flag = Arc::new(AtomicBool::new(false));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop_flag));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(&stop_flag));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop_flag));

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
                {"providerInstanceId": "opencode", "constraints": [],
                 "runtimeModes": ["approval-required", "full-access"]},
                {"providerInstanceId": "toma", "constraints": [],
                 "runtimeModes": ["approval-required", "full-access"]},
                {"providerInstanceId": "codex", "constraints": []},
                {"providerInstanceId": "claudeAgent", "constraints": []},
                {"providerInstanceId": "grok", "constraints": [], "runtimeModes": ["full-access"]},
                {"providerInstanceId": "off", "constraints": ["Provider instance is disabled."]}
            ],
            "routes": [{
                "name": "cheap-work",
                "entries": [
                    sample_entry("opencode", "free", false),
                    sample_entry("toma", "hydrogen", true),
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
        assert_eq!(keys, HashSet::from(["free", "hydrogen", "fast", "model"]));
        assert!(skipped["hydrogen"].contains("usage 99%"));
        assert!(skipped["fast"].contains("approval-required"));
    }

    #[test]
    fn public_allows_third_party_entries() {
        assert_eq!(
            plan("public", None).unwrap().0,
            vec!["free", "luna", "haiku"]
        );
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
        ] {
            fs::write(&runtime, json!({"origin": bad}).to_string()).unwrap();
            assert!(
                server_origin(tmp.path().to_str().unwrap()).is_err(),
                "{bad}"
            );
        }
        fs::write(
            &runtime,
            json!({"origin": "http://127.0.0.1:3773"}).to_string(),
        )
        .unwrap();
        assert_eq!(
            server_origin(tmp.path().to_str().unwrap()).unwrap(),
            "http://127.0.0.1:3773"
        );
    }
}
