// Copyright (c) 2026 Tyler Martin
// Licensed under FSL-1.1-ALv2 (see LICENSE)

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use serde_json::{Value, json};

fn envelope_bin() -> &'static str {
    env!("CARGO_BIN_EXE_envelope")
}

// ── Per-agent identity helpers ──────────────────────────────────────

fn run_cli(home: &std::path::Path, args: &[&str], token: Option<&str>) -> std::process::Output {
    let mut cmd = Command::new(envelope_bin());
    cmd.args(args).env("HOME", home).env("ENVELOPE_HOME", home);
    if let Some(t) = token {
        cmd.env("ENVELOPE_AGENT_TOKEN", t);
    } else {
        // Test-only legacy coverage is explicit: production MCP now fails closed
        // without an identity token.
        cmd.env("ENVELOPE_MCP_UNSAFE_ALLOW_ANONYMOUS", "1");
    }
    cmd.output().expect("run envelope cli")
}

fn run_cli_with_stdin(
    home: &std::path::Path,
    args: &[&str],
    token: Option<&str>,
    input: &str,
) -> std::process::Output {
    let mut cmd = Command::new(envelope_bin());
    cmd.args(args)
        .env("HOME", home)
        .env("ENVELOPE_HOME", home)
        .stdin(Stdio::piped());
    if let Some(t) = token {
        cmd.env("ENVELOPE_AGENT_TOKEN", t);
    } else {
        // Test-only legacy coverage is explicit: production MCP now fails closed
        // without an identity token.
        cmd.env("ENVELOPE_MCP_UNSAFE_ALLOW_ANONYMOUS", "1");
    }
    let mut child = cmd.spawn().expect("spawn envelope cli");
    child
        .stdin
        .as_mut()
        .expect("envelope stdin")
        .write_all(format!("{input}\n").as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("wait for envelope cli")
}

/// Seed one offline account so send/reply draft paths can resolve credentials
/// without any network. Uses the insecure machine key (test-only).
fn seed_account(home: &std::path::Path) {
    let out = run_cli_with_stdin(
        home,
        &[
            "accounts",
            "add",
            "--skip-login-check",
            "--email",
            "test@example.test",
            "--password-stdin",
            "--smtp-host",
            "smtp.example.test",
            "--smtp-port",
            "587",
            "--imap-host",
            "imap.example.test",
            "--imap-port",
            "993",
            "--insecure-machine-key",
            "--json",
        ],
        None,
        "pw",
    );
    assert!(out.status.success(), "seed account failed");
}

/// Create an agent and return (token, agent_id).
fn create_agent(home: &std::path::Path, name: &str) -> (String, String) {
    let out = run_cli(home, &["--json", "agent", "create", name], None);
    assert!(out.status.success(), "agent create failed");
    let v: Value = serde_json::from_slice(&out.stdout).expect("agent create JSON");
    (
        v["token"].as_str().unwrap().to_string(),
        v["id"].as_str().unwrap().to_string(),
    )
}

fn set_policy(home: &std::path::Path, name: &str, actions: &str, ceiling: &str) {
    let out = run_cli(
        home,
        &[
            "agent",
            "policy",
            "set",
            name,
            "--allow-accounts",
            "*",
            "--allow-folders",
            "*",
            "--allow-actions",
            actions,
            "--send-mode-ceiling",
            ceiling,
        ],
        None,
    );
    assert!(out.status.success(), "policy set failed");
}

fn set_policy_with_folders(home: &std::path::Path, name: &str, actions: &str, folders: &str) {
    let out = run_cli(
        home,
        &[
            "agent",
            "policy",
            "set",
            name,
            "--allow-accounts",
            "*",
            "--allow-folders",
            folders,
            "--allow-actions",
            actions,
            "--send-mode-ceiling",
            "draft-only",
        ],
        None,
    );
    assert!(out.status.success(), "policy set failed");
}

/// A local IMAP listener that reports whether MCP opened a socket. It remains
/// live until dropped so parallel test scheduling cannot turn a policy result
/// into a connection-refused false negative.
struct ImapConnectionProbe {
    connected: Receiver<bool>,
    stop: Sender<()>,
}

impl Drop for ImapConnectionProbe {
    fn drop(&mut self) {
        let _ = self.stop.send(());
    }
}

/// Point the test account at a local listener. A successful connection is
/// immediately closed so execution can reach the handler boundary without
/// contacting a real mailbox.
fn imap_connection_probe(home: &std::path::Path) -> ImapConnectionProbe {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind IMAP probe");
    listener
        .set_nonblocking(true)
        .expect("make IMAP probe nonblocking");
    let port = listener.local_addr().expect("IMAP probe address").port();
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    db.conn()
        .execute(
            "UPDATE accounts SET imap_host = '127.0.0.1', imap_port = ?1",
            [i64::from(port)],
        )
        .expect("point account at IMAP probe");

    let (connected_tx, connected) = mpsc::channel();
    let (stop, stop_rx) = mpsc::channel();
    std::thread::spawn(move || {
        loop {
            match listener.accept() {
                Ok((_stream, _addr)) => {
                    let _ = connected_tx.send(true);
                    return;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    if stop_rx.recv_timeout(Duration::from_millis(10)).is_ok() {
                        return;
                    }
                }
                Err(_) => {
                    let _ = connected_tx.send(false);
                    return;
                }
            }
        }
    });
    ImapConnectionProbe { connected, stop }
}

/// Seed a draft record directly in the store and return its id, feeding
/// send_draft without any network. `draft create` now requires a live IMAP
/// APPEND (drafts must land in the real Drafts folder), and the seed account
/// points at an unreachable host — but the send-ceiling behavior under test is
/// independent of the IMAP transport, so we insert the draft row directly.
fn create_local_draft(home: &std::path::Path, to: &str) -> String {
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    let account_id: String = db
        .conn()
        .query_row("SELECT id FROM accounts LIMIT 1", [], |r| r.get(0))
        .expect("seed account id");
    let draft = db
        .create_draft(
            &account_id,
            to,
            Some("hi"),
            Some("x"),
            None,
            None,
            None,
            None,
            Some("cli"),
        )
        .expect("create draft record");
    draft.id
}

/// Send one framed tools/call and return the parsed tool-result text as JSON,
/// plus whether the MCP layer marked it an error.
fn tool_call(
    home: &std::path::Path,
    token: Option<&str>,
    name: &str,
    arguments: Value,
) -> (Value, bool) {
    let mut cmd = Command::new(envelope_bin());
    cmd.arg("mcp").env("HOME", home).env("ENVELOPE_HOME", home);
    if let Some(t) = token {
        cmd.env("ENVELOPE_AGENT_TOKEN", t);
    } else {
        // Test-only legacy coverage is explicit: production MCP now fails closed
        // without an identity token.
        cmd.env("ENVELOPE_MCP_UNSAFE_ALLOW_ANONYMOUS", "1");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stdout = BufReader::new(stdout);

    write_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }),
    );
    let resp = read_message(&mut stdout);
    drop(stdin);
    child.wait().expect("wait mcp");

    let result = &resp["result"];
    let is_error = result["isError"].as_bool().unwrap_or(false);
    let text = result["content"][0]["text"]
        .as_str()
        .expect("tool result text");
    // Denials arrive as `Error: {json}`; strip the prefix so callers parse JSON.
    let json_text = text.strip_prefix("Error: ").unwrap_or(text);
    let parsed = serde_json::from_str(json_text).unwrap_or_else(|_| json!({ "_raw": text }));
    (parsed, is_error)
}

/// Like [`tool_call`] but injects extra environment variables on the MCP server
/// process (e.g. a mock `ENVELOPE_GOVERNOR_BIN` / `ENVELOPE_GOVERNOR_MODE`).
fn tool_call_env(
    home: &std::path::Path,
    token: Option<&str>,
    name: &str,
    arguments: Value,
    extra_env: &[(&str, &str)],
) -> (Value, bool) {
    let mut cmd = Command::new(envelope_bin());
    cmd.arg("mcp").env("HOME", home).env("ENVELOPE_HOME", home);
    if let Some(t) = token {
        cmd.env("ENVELOPE_AGENT_TOKEN", t);
    } else {
        // Test-only legacy coverage is explicit: production MCP now fails closed
        // without an identity token.
        cmd.env("ENVELOPE_MCP_UNSAFE_ALLOW_ANONYMOUS", "1");
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stdout = BufReader::new(stdout);

    write_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }),
    );
    let resp = read_message(&mut stdout);
    drop(stdin);
    child.wait().expect("wait mcp");

    let result = &resp["result"];
    let is_error = result["isError"].as_bool().unwrap_or(false);
    let text = result["content"][0]["text"]
        .as_str()
        .expect("tool result text");
    let json_text = text.strip_prefix("Error: ").unwrap_or(text);
    let parsed = serde_json::from_str(json_text).unwrap_or_else(|_| json!({ "_raw": text }));
    (parsed, is_error)
}

/// Write an executable mock Governor binary that prints a fixed verdict and exits
/// 0. Returns its path. Unix-only (the dev/CI target).
#[cfg(all(unix, feature = "governor"))]
fn write_mock_governor(dir: &std::path::Path, decision: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("mock-governor.sh");
    let script = format!(
        "#!/bin/sh\nprintf '{{\"decision\": \"{decision}\", \"state\": \"review_required\"}}'\nexit 0\n"
    );
    std::fs::write(&path, script).expect("write mock governor");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

fn db_path(home: &std::path::Path) -> std::path::PathBuf {
    home.join("envelope-email/envelope.db")
}

fn spawn_mcp(home: &std::path::Path) -> Child {
    Command::new(envelope_bin())
        .arg("mcp")
        .env("HOME", home)
        .env("ENVELOPE_HOME", home)
        .env("ENVELOPE_MCP_UNSAFE_ALLOW_ANONYMOUS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn envelope mcp")
}

/// Spec framing (MCP stdio): one compact JSON-RPC object per line, `\n`-terminated.
fn write_line(stdin: &mut ChildStdin, value: &Value) {
    let mut body = serde_json::to_vec(value).expect("serialize request");
    body.push(b'\n');
    stdin.write_all(&body).expect("write line");
    stdin.flush().expect("flush line");
}

/// Legacy LSP-style framing; the server still accepts it on input.
fn write_framed(stdin: &mut ChildStdin, value: &Value) {
    let body = serde_json::to_vec(value).expect("serialize request");
    write!(stdin, "Content-Length: {}\r\n\r\n", body.len()).expect("write frame header");
    stdin.write_all(&body).expect("write frame body");
    stdin.flush().expect("flush frame");
}

/// Read one server message: exactly one `\n`-terminated JSON line, no headers.
fn read_message(stdout: &mut BufReader<ChildStdout>) -> Value {
    let mut line = String::new();
    let bytes = stdout.read_line(&mut line).expect("read response line");
    assert_ne!(bytes, 0, "EOF while waiting for MCP response");
    assert!(
        line.ends_with('\n'),
        "response must be newline-terminated, got: {line:?}"
    );
    assert!(
        line.starts_with('{'),
        "response must be a bare JSON line (no Content-Length header), got: {line:?}"
    );
    serde_json::from_str(line.trim_end_matches(['\r', '\n'])).expect("parse response JSON")
}

/// Log events go to stderr. With every level enabled, stdout still carries
/// the JSON-RPC stream and nothing else, and the log lines a tool's IMAP
/// connection writes show up on stderr.
#[test]
fn mcp_stdio_logs_go_to_stderr_never_stdout() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let _probe = imap_connection_probe(home);
    let mut child = Command::new(envelope_bin())
        .arg("mcp")
        .env("HOME", home)
        .env("ENVELOPE_HOME", home)
        .env("ENVELOPE_MCP_UNSAFE_ALLOW_ANONYMOUS", "1")
        .env("RUST_LOG", "trace")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn envelope mcp");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));

    write_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "inbox", "arguments": {} }
        }),
    );
    let resp = read_message(&mut stdout);
    assert_eq!(resp["id"], 1, "{resp}");
    drop(stdin);
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut stdout, &mut rest).expect("read stdout");
    let out = child.wait_with_output().expect("wait mcp");
    let stderr = String::from_utf8_lossy(&out.stderr);

    for line in rest.lines().filter(|l| !l.trim().is_empty()) {
        assert!(
            serde_json::from_str::<Value>(line).is_ok(),
            "stdout must carry JSON-RPC only, got: {line:?}"
        );
    }
    assert!(
        stderr.contains("connecting to IMAP"),
        "RUST_LOG=trace must put log lines on stderr:\n{stderr}"
    );
}

/// The same split for `--json` commands: logs on stderr, stdout parseable.
#[test]
fn json_output_carries_no_log_lines() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let _probe = imap_connection_probe(home);
    let out = Command::new(envelope_bin())
        .args(["--json", "inbox"])
        .env("HOME", home)
        .env("ENVELOPE_HOME", home)
        .env("RUST_LOG", "trace")
        .output()
        .expect("run envelope --json inbox");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        assert!(
            serde_json::from_str::<Value>(line).is_ok(),
            "--json stdout must carry JSON only, got: {line:?}\nstderr:\n{stderr}"
        );
    }
    assert!(
        stderr.contains("connecting to IMAP"),
        "RUST_LOG=trace must put log lines on stderr:\n{stderr}"
    );
}

#[test]
fn mcp_stdio_accepts_content_length_framed_initialize_and_tools_list() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let mut child = spawn_mcp(temp.path());
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stdout = BufReader::new(stdout);

    write_framed(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "envelope-test", "version": "0" }
            }
        }),
    );
    let init = read_message(&mut stdout);
    assert_eq!(init["jsonrpc"], "2.0");
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["serverInfo"]["name"], "envelope");

    write_framed(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    );
    let tools = read_message(&mut stdout);
    let tool_entries = tools["result"]["tools"].as_array().expect("tools array");
    // 23 mailbox tools (incl. read-only threat_show) + the read-only
    // governor_catalog discovery tool (v2).
    assert_eq!(tool_entries.len(), 24);
    for name in [
        "bulk",
        "thread",
        "rules_preview",
        "rules_run",
        "watch_status",
        "snooze",
        "governor_catalog",
        "threat_show",
    ] {
        assert!(
            tool_entries.iter().any(|tool| tool["name"] == name),
            "tool {name} must be advertised"
        );
    }
    assert!(tool_entries.iter().any(|tool| tool["name"] == "send"));
    assert!(
        tool_entries
            .iter()
            .any(|tool| tool["name"] == "create_reply_draft")
    );
    assert!(
        tool_entries
            .iter()
            .any(|tool| tool["name"] == "modify_draft")
    );
    assert!(tool_entries.iter().any(|tool| tool["name"] == "send_draft"));
    assert_eq!(
        tool_entries
            .iter()
            .find(|tool| tool["name"] == "send")
            .expect("send tool")["inputSchema"]["properties"]["send_mode"]["default"],
        "draft-only"
    );

    drop(stdin);
    let status = child.wait().expect("wait for mcp process");
    assert!(status.success());
}

#[test]
fn mcp_stdio_speaks_newline_delimited_json_rpc_per_spec() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let mut child = spawn_mcp(temp.path());
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stdout = BufReader::new(stdout);

    // Official SDK clients (Python `stdio_client`, Claude Code, Codex) write one
    // JSON object per line and expect the same back — no Content-Length header.
    write_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "envelope-test", "version": "0" }
            }
        }),
    );
    let mut raw = String::new();
    stdout
        .read_line(&mut raw)
        .expect("read initialize response");
    assert!(
        raw.starts_with('{') && raw.ends_with('\n'),
        "expected a bare JSON line, got: {raw:?}"
    );
    assert!(
        !raw.to_ascii_lowercase().contains("content-length"),
        "no LSP headers on stdout: {raw:?}"
    );
    let init: Value = serde_json::from_str(raw.trim_end()).expect("parse initialize response");
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["serverInfo"]["name"], "envelope");

    // The SDK follows initialize with a notification (no id, must not be
    // answered); blank lines between messages are skipped.
    write_line(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );
    stdin.write_all(b"\n").expect("blank line");
    write_line(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    );
    let tools = read_message(&mut stdout);
    assert_eq!(
        tools["id"], 2,
        "notification must not produce a response; next line is tools/list"
    );
    assert_eq!(
        tools["result"]["tools"]
            .as_array()
            .expect("tools array")
            .len(),
        24
    );

    drop(stdin);
    let status = child.wait().expect("wait for mcp process");
    assert!(status.success());
}

#[test]
fn mcp_content_tools_advertise_untrusted_trust_boundary() {
    // The content-returning MCP tools (read, inbox, search) must document that
    // their results are wrapped in the untrusted-content trust envelope, and
    // tools that do not return external email content must NOT. This asserts the
    // advertised contract via tools/list without touching any mailbox.
    let temp = tempfile::tempdir().expect("temp HOME");
    let mut child = spawn_mcp(temp.path());
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stdout = BufReader::new(stdout);

    write_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "envelope-test", "version": "0" }
            }
        }),
    );
    let _init = read_message(&mut stdout);

    write_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    );
    let tools = read_message(&mut stdout);
    let entries = tools["result"]["tools"].as_array().expect("tools array");

    let description_of = |name: &str| -> String {
        entries
            .iter()
            .find(|tool| tool["name"] == name)
            .unwrap_or_else(|| panic!("tool {name} must exist"))["description"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };

    for wrapped in ["read", "inbox", "search"] {
        let desc = description_of(wrapped);
        assert!(
            desc.contains("UNTRUSTED") && desc.contains("_envelope_trust"),
            "wrapped tool {wrapped} description must document the untrusted trust envelope, got: {desc}"
        );
    }
    for unwrapped in ["folders", "accounts"] {
        let desc = description_of(unwrapped);
        assert!(
            !desc.contains("_envelope_trust"),
            "unwrapped tool {unwrapped} description must not advertise the trust envelope, got: {desc}"
        );
    }

    drop(stdin);
    child.wait().expect("wait for mcp process");
}

/// Policy actions that only read. A tool authorized under one of these is
/// labeled read-only and a tool under any other action is not, so a tool with
/// a new action counts as a writer until someone classifies the action here.
const READ_ACTIONS: [&str; 7] = [
    "accounts.list",
    "inbox.read",
    "folders.list",
    "contacts.read",
    "draft.read",
    "rules.read",
    "watch.read",
];

#[test]
fn mcp_tools_list_labels_every_tool_by_its_policy_action() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let mut child = spawn_mcp(temp.path());
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    write_line(
        &mut stdin,
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}),
    );
    let _ = read_message(&mut stdout);
    write_line(
        &mut stdin,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    );
    let listed = read_message(&mut stdout);
    drop(stdin);
    child.wait().expect("wait mcp");
    let tools = listed["result"]["tools"].as_array().expect("tools array");

    // The contract export prints the binary's own tool-to-action map.
    let output = Command::new(envelope_bin())
        .arg("contract")
        .env("HOME", temp.path())
        .env("ENVELOPE_HOME", temp.path())
        .output()
        .expect("run contract");
    assert!(output.status.success());
    let contract: Value = serde_json::from_slice(&output.stdout).expect("contract JSON");
    let identity = &contract["agent_identity"];
    let action_map = identity["tool_action_map"].as_object().expect("action map");
    let always_allowed = identity["always_allowed_readonly_tools"]
        .as_array()
        .expect("always-allowed tools");

    let mut send_tools = Vec::new();
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        let hints = &tool["annotations"];
        assert!(
            hints["title"].as_str().is_some_and(|t| !t.is_empty()),
            "{name} has no annotations.title: {hints}"
        );
        for hint in [
            "readOnlyHint",
            "destructiveHint",
            "idempotentHint",
            "openWorldHint",
        ] {
            assert!(
                hints[hint].is_boolean(),
                "{name} must set {hint} explicitly: {hints}"
            );
        }

        let read_only = match action_map.get(name).and_then(Value::as_str) {
            Some(action) => {
                if action == "send" {
                    send_tools.push(name);
                }
                READ_ACTIONS.contains(&action)
            }
            None => {
                assert!(
                    always_allowed.iter().any(|t| t == name),
                    "{name} has no policy action and is not an always-allowed read"
                );
                true
            }
        };
        assert_eq!(
            hints["readOnlyHint"],
            read_only,
            "{name} (action {:?}) is labeled readOnlyHint={}",
            action_map.get(name),
            hints["readOnlyHint"]
        );
        if send_tools.contains(&name) {
            assert_eq!(hints["destructiveHint"], true, "{name} sends mail");
            assert_eq!(hints["openWorldHint"], true, "{name} sends mail");
        }
    }
    send_tools.sort_unstable();
    assert_eq!(send_tools, ["reply", "send", "send_draft"]);
    for name in action_map.keys() {
        assert!(
            tools.iter().any(|t| t["name"] == name.as_str()),
            "tool_action_map names {name}, which tools/list does not list"
        );
    }
}

#[test]
fn contract_export_declares_untrusted_trust_model() {
    // The additive trust_model block must describe the wrapper for MCP consumers.
    let temp = tempfile::tempdir().expect("temp HOME");
    let output = Command::new(envelope_bin())
        .arg("contract")
        .env("HOME", temp.path())
        .env("ENVELOPE_HOME", temp.path())
        .output()
        .expect("run contract");
    assert!(output.status.success());
    let contract: Value = serde_json::from_slice(&output.stdout).expect("contract JSON");

    // v4 documents the send-authority and OTP authentication changes.
    assert_eq!(contract["schema"], "envelope.agent_contract.v4");

    let untrusted = &contract["trust_model"]["untrusted_content"];
    assert_eq!(untrusted["marker_key"], "_envelope_trust");
    assert_eq!(untrusted["marker_value"], "untrusted-content");
    assert_eq!(untrusted["warning_key"], "_warning");
    assert_eq!(untrusted["content_key"], "content");
    let wrapped = untrusted["wrapped_tools"]
        .as_array()
        .expect("wrapped_tools array");
    for name in ["inbox", "read", "search"] {
        assert!(
            wrapped.iter().any(|t| t == name),
            "trust_model must list {name} as wrapped"
        );
    }
    assert!(
        untrusted["applies_to"]
            .as_array()
            .expect("applies_to array")
            .iter()
            .any(|c| c == "mcp"),
        "trust_model must apply to mcp"
    );
}

#[test]
fn mcp_config_includes_runtime_snippets_and_draft_only_safety() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let output = Command::new(envelope_bin())
        .arg("mcp")
        .arg("--config")
        .env("HOME", temp.path())
        .env("ENVELOPE_HOME", temp.path())
        .output()
        .expect("run mcp --config");

    assert!(output.status.success());
    let config: Value = serde_json::from_slice(&output.stdout).expect("config JSON");
    let server = &config["mcpServers"]["envelope"];
    assert!(
        server["command"]
            .as_str()
            .unwrap_or_default()
            .ends_with("envelope")
    );
    assert_eq!(server["args"], json!(["mcp"]));
    assert_eq!(server["env"]["HOME"], temp.path().display().to_string());
    assert!(
        server["env"]["ENVELOPE_AGENT_TOKEN"]
            .as_str()
            .unwrap_or_default()
            .contains("REQUIRED"),
        "generated MCP config must require an identity token"
    );

    let setup = &config["envelopeAgentSetup"];
    assert!(
        setup["sendSafety"]
            .as_str()
            .unwrap_or_default()
            .contains("draft-only")
    );
    for runtime in ["claudeCode", "codex", "hermes"] {
        let runtime_setup = &setup[runtime];
        assert!(
            runtime_setup["target"]
                .as_str()
                .unwrap_or_default()
                .contains("config")
        );
        assert_eq!(runtime_setup["commandPath"], server["command"]);
        assert_eq!(runtime_setup["env"], server["env"]);
        assert!(
            runtime_setup["draftOnlySafety"]
                .as_str()
                .unwrap_or_default()
                .contains("draft-only")
        );
        let snippet = runtime_setup["snippet"].as_str().expect("runtime snippet");
        assert!(snippet.contains(server["command"].as_str().expect("command path")));
        assert!(snippet.contains("HOME"));
    }
}

// ── Per-agent identity: MCP enforcement ─────────────────────────────

#[test]
fn mcp_startup_fails_loud_without_identity_or_unsafe_override() {
    // The default process environment must not silently regain anonymous
    // full-mailbox MCP. Explicitly clear both variables so this remains true if a
    // test runner or shell happens to set either one.
    let temp = tempfile::tempdir().expect("temp HOME");
    let mut child = Command::new(envelope_bin())
        .arg("mcp")
        .env("HOME", temp.path())
        .env("ENVELOPE_HOME", temp.path())
        .env_remove("ENVELOPE_AGENT_TOKEN")
        .env_remove("ENVELOPE_MCP_UNSAFE_ALLOW_ANONYMOUS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    drop(child.stdin.take());
    let out = child.wait_with_output().expect("wait mcp");
    assert!(!out.status.success(), "identity-less MCP must fail startup");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("ENVELOPE_AGENT_TOKEN")
            && stderr.contains("ENVELOPE_MCP_UNSAFE_ALLOW_ANONYMOUS"),
        "startup error must state the identity requirement and explicit compatibility override; got: {stderr}"
    );
}

#[test]
fn mcp_startup_fails_loud_on_unknown_token() {
    // A set-but-unknown ENVELOPE_AGENT_TOKEN must fail startup and never fall
    // back to anonymous. We feed a valid initialize request; the process should
    // exit non-zero without ever answering it.
    let temp = tempfile::tempdir().expect("temp HOME");
    let mut child = Command::new(envelope_bin())
        .arg("mcp")
        .env("HOME", temp.path())
        .env("ENVELOPE_HOME", temp.path())
        .env(
            "ENVELOPE_AGENT_TOKEN",
            "envtok_deadbeefdeadbeefdeadbeefdeadbeef",
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    // Close stdin immediately; startup resolution happens before the read loop.
    drop(child.stdin.take());
    let out = child.wait_with_output().expect("wait mcp");
    assert!(
        !out.status.success(),
        "unknown agent token must fail MCP startup"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("ENVELOPE_AGENT_TOKEN") && stderr.contains("refusing to start"),
        "startup error must name the env var and refuse; got: {stderr}"
    );
}

#[test]
fn mcp_startup_fails_loud_on_revoked_token() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    let (token, _id) = create_agent(home, "skippy");
    let revoked = run_cli(home, &["agent", "revoke", "skippy"], None);
    assert!(revoked.status.success());

    let mut child = Command::new(envelope_bin())
        .arg("mcp")
        .env("HOME", home)
        .env("ENVELOPE_HOME", home)
        .env("ENVELOPE_AGENT_TOKEN", &token)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    drop(child.stdin.take());
    let out = child.wait_with_output().expect("wait mcp");
    assert!(
        !out.status.success(),
        "revoked agent token must fail MCP startup"
    );
}

#[test]
fn mcp_restrictive_policy_denies_tool_with_stable_code() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _id) = create_agent(home, "skippy");
    // Only inbox.read is allowed; a send tool call must be denied before dispatch.
    set_policy(home, "skippy", "inbox.read", "draft-only");

    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "send",
        json!({ "to": "a@b.test", "subject": "hi", "body": "x" }),
    );
    assert!(is_error, "denied tool must be reported as an MCP error");
    assert_eq!(payload["code"], "agent_policy_denied_action");
    // No recipient address may leak into the denial.
    assert!(!payload.to_string().contains("a@b.test"));
}

#[test]
fn mcp_move_message_denies_disallowed_source_before_mailbox_action() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _id) = create_agent(home, "skippy");
    set_policy_with_folders(home, "skippy", "move", "Archive");
    let probe = imap_connection_probe(home);

    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "move_message",
        json!({ "uid": 1, "from_folder": "Sensitive", "to_folder": "Archive" }),
    );

    assert!(is_error, "disallowed source must be refused: {payload}");
    assert_eq!(payload["code"], "agent_policy_denied_folder");
    assert!(
        !matches!(
            probe.connected.recv_timeout(Duration::from_secs(1)),
            Ok(true)
        ),
        "a denied source must not reach the source mailbox: {payload}"
    );
}

#[test]
fn mcp_move_message_denies_disallowed_destination() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _id) = create_agent(home, "skippy");
    set_policy_with_folders(home, "skippy", "move", "Source");
    let probe = imap_connection_probe(home);

    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "move_message",
        json!({ "uid": 1, "from_folder": "Source", "to_folder": "Archive" }),
    );

    assert!(
        is_error,
        "disallowed destination must be refused: {payload}"
    );
    assert_eq!(payload["code"], "agent_policy_denied_folder");
    assert!(
        !matches!(
            probe.connected.recv_timeout(Duration::from_secs(1)),
            Ok(true)
        ),
        "a denied destination must not reach the mailbox: {payload}"
    );
}

#[test]
fn mcp_move_message_with_both_folders_allowed_reaches_execution() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _id) = create_agent(home, "skippy");
    set_policy_with_folders(home, "skippy", "move", "Source,Archive");
    let probe = imap_connection_probe(home);

    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "move_message",
        json!({ "uid": 1, "from_folder": "Source", "to_folder": "Archive" }),
    );

    assert!(
        is_error,
        "the closed test IMAP socket must abort execution: {payload}"
    );
    assert_ne!(
        payload["code"], "agent_policy_denied_folder",
        "both allowed folders must clear policy: {payload}"
    );
    assert!(
        probe
            .connected
            .recv_timeout(Duration::from_secs(5))
            .expect("IMAP probe result"),
        "both allowed folders must preserve move execution: {payload}"
    );
}

#[test]
fn mcp_move_message_anonymous_behavior_reaches_execution_unchanged() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let probe = imap_connection_probe(home);

    let (payload, is_error) = tool_call(
        home,
        None,
        "move_message",
        json!({ "uid": 1, "from_folder": "Sensitive", "to_folder": "Archive" }),
    );

    assert!(
        is_error,
        "the closed test IMAP socket must abort execution: {payload}"
    );
    assert_ne!(
        payload["code"], "agent_policy_denied_folder",
        "anonymous compatibility mode must remain unfiltered by agent policy: {payload}"
    );
    assert!(
        probe
            .connected
            .recv_timeout(Duration::from_secs(5))
            .expect("IMAP probe result"),
        "anonymous move must retain its existing execution path: {payload}"
    );
}

#[test]
fn mcp_allowed_send_clamps_to_ceiling_and_attributes_agent() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    make_send_only(home);
    let (token, agent_id) = create_agent(home, "skippy");
    // send allowed, but ceiling is draft-only: an autonomous request must clamp.
    set_policy(home, "skippy", "send", "draft-only");

    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "send",
        json!({
            "to": "a@b.test",
            "subject": "hi",
            "body": "x",
            "attributes": ["informational"],
            "send_mode": "autonomous-send"
        }),
    );
    assert!(!is_error, "allowed send must pass authorization: {payload}");
    // Clamped down: draft-only ceiling forces a draft even for an autonomous request.
    assert_eq!(payload["status"], "drafted");
    assert_eq!(payload["send_mode"], "draft-only");
    assert_eq!(payload["sent"], false);

    // The send-policy audit event is attributed to the acting agent id.
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    let attributed: i64 = db
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM events WHERE agent_id = ?1 AND event_type LIKE 'send_policy.%'",
            [&agent_id],
            |row| row.get(0),
        )
        .expect("count attributed events");
    assert!(
        attributed >= 1,
        "the mutating send must record a send-policy event attributed to the agent"
    );
}

#[test]
fn mcp_anonymous_send_default_mode_is_draft_only() {
    // With no ENVELOPE_AGENT_TOKEN the MCP send tool defaults send_mode to
    // draft-only. A valid `attributes` declaration is required (v2), and the
    // outcome is a draft — no policy applies.
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    make_send_only(home);

    let (payload, is_error) = tool_call(
        home,
        None,
        "send",
        json!({ "to": "a@b.test", "subject": "hi", "body": "x", "attributes": ["informational"] }),
    );
    assert!(!is_error, "anonymous send must not be denied: {payload}");
    assert_eq!(payload["status"], "drafted");
    assert_eq!(payload["send_mode"], "draft-only");
}

#[test]
fn mcp_draft_only_send_without_attributes_is_attributes_required() {
    // v2: the mandatory-attributes rule is enforced at the handler boundary even
    // when the policy outcome would be draft-only — a missing declaration returns
    // structured attributes_required, not a silently-created draft.
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);

    let (payload, is_error) = tool_call(
        home,
        None,
        "send",
        json!({ "to": "a@b.test", "subject": "hi", "body": "x" }),
    );
    assert!(is_error, "missing attributes must be refused: {payload}");
    assert_eq!(payload["error"]["code"], "attributes_required");
    // Nothing was created — the draft-only path never ran.
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    let count: i64 = db
        .conn()
        .query_row("SELECT COUNT(*) FROM drafts", [], |r| r.get(0))
        .expect("count drafts");
    assert_eq!(count, 0, "no draft created when attributes are missing");
}

#[test]
fn mcp_send_draft_under_draft_only_ceiling_never_sends() {
    // Regression: send_draft dispatched straight to the shared send primitive
    // (Governor gate only), bypassing the per-agent send-mode ceiling. An agent
    // with a draft-only ceiling — even with the `send` action allowed and all
    // three confirmation flags set — must never reach SMTP.
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, agent_id) = create_agent(home, "skippy");
    set_policy(home, "skippy", "send", "draft-only");

    let draft_id = create_local_draft(home, "a@b.test");

    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "send_draft",
        json!({
            "draft_id": draft_id,
            "attributes": ["informational"],
            "confirm_send": true,
            "send_now": true,
            "confirm_send_now": true
        }),
    );

    // Ceiling wins over every confirmation flag: no SMTP path is reached.
    assert!(
        !is_error,
        "ceiling block is a non-sent drafted outcome, not an error: {payload}"
    );
    assert_eq!(payload["status"], "drafted");
    assert_eq!(payload["send_mode"], "draft-only");
    assert_eq!(payload["sent"], false);
    assert_eq!(payload["draft_id"], draft_id);

    // The draft still exists (it was never consumed by a send).
    let out = run_cli(home, &["draft", "show", &draft_id, "--json"], Some(&token));
    assert!(
        out.status.success(),
        "draft must still exist after blocked send"
    );

    // The ceiling decision is recorded as a send-policy event attributed to the agent.
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    let attributed: i64 = db
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM events WHERE agent_id = ?1 AND event_type LIKE 'send_policy.%'",
            [&agent_id],
            |row| row.get(0),
        )
        .expect("count attributed events");
    assert!(
        attributed >= 1,
        "the blocked send_draft must record a send-policy event attributed to the agent"
    );
}

#[test]
fn mcp_send_draft_confirm_send_ceiling_passes_ceiling_check() {
    // A confirm-send ceiling on a human-approved draft must NOT be blocked by
    // the ceiling logic itself: the send clears the ceiling and proceeds to the
    // normal dispatch (here it queues into the outbox). It must not return the
    // ceiling-denial (status=drafted / send_mode=draft-only). A valid `attributes`
    // declaration is supplied (v2 requires it) and the default cooldown queue path
    // keeps this deterministic — no Governor spawn, no SMTP.
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _agent_id) = create_agent(home, "skippy");
    set_policy(home, "skippy", "send", "confirm-send");

    let draft_id = create_local_draft(home, "a@b.test");
    // Confirmation is a human approval; the call's confirm_send is intent only.
    approve_draft(home, &draft_id);

    let (payload, _is_error) = tool_call(
        home,
        Some(&token),
        "send_draft",
        json!({
            "draft_id": draft_id,
            "attributes": ["informational"],
            "confirm_send": true
        }),
    );

    // The ceiling check passed: the outcome is NOT the ceiling-denial shape.
    assert_ne!(
        payload["status"], "drafted",
        "confirm-send ceiling must not be forced to a draft: {payload}"
    );
    assert_ne!(
        payload["send_mode"], "draft-only",
        "confirm-send ceiling must not clamp to draft-only: {payload}"
    );
    assert_eq!(payload["status"], "scheduled", "{payload}");
}

/// Give an agent the `send` action, an `allowlisted-send` ceiling, and a stored
/// recipient allowlist (comma-separated email/@domain patterns).
fn set_allowlisted_send_policy(home: &std::path::Path, name: &str, recipients: &str) {
    let out = run_cli(
        home,
        &[
            "agent",
            "policy",
            "set",
            name,
            "--allow-accounts",
            "*",
            "--allow-folders",
            "*",
            "--allow-actions",
            "send",
            "--send-mode-ceiling",
            "allowlisted-send",
            "--allow-recipients",
            recipients,
        ],
        None,
    );
    assert!(out.status.success(), "policy set failed");
}

/// The draft's send schedule and status, read straight from the store.
fn draft_schedule(home: &std::path::Path, draft_id: &str) -> (Option<String>, String) {
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    let draft = db
        .get_draft(draft_id)
        .expect("read draft")
        .expect("draft exists");
    (draft.send_after, draft.status.as_str().to_string())
}

/// The send-policy event types recorded for an agent, oldest first.
fn send_policy_events(home: &std::path::Path, agent_id: &str) -> Vec<String> {
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT event_type FROM events WHERE agent_id = ?1 AND event_type LIKE 'send_policy.%' ORDER BY created_at",
        )
        .expect("prepare events query");
    stmt.query_map([agent_id], |row| row.get::<_, String>(0))
        .expect("query events")
        .map(|r| r.expect("event row"))
        .collect()
}

fn confirmed_send_draft(draft_id: &str) -> Value {
    json!({
        "draft_id": draft_id,
        "attributes": ["informational"],
        "confirm_send": true
    })
}

#[test]
fn send_draft_allowlisted_denies_unlisted_and_never_queues() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, agent_id) = create_agent(home, "skippy");
    set_allowlisted_send_policy(home, "skippy", "ok@example.test");
    let draft_id = create_local_draft(home, "stranger@example.test");

    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "send_draft",
        confirmed_send_draft(&draft_id),
    );

    assert!(is_error, "a policy denial is a tool error: {payload}");
    assert_eq!(payload["status"], "denied", "{payload}");
    assert_eq!(
        payload["error"]["code"], "send_recipient_not_allowlisted",
        "{payload}"
    );
    assert_eq!(payload["send_mode"], "allowlisted-send", "{payload}");
    assert_eq!(payload["draft_id"], draft_id.as_str(), "{payload}");
    let (send_after, status) = draft_schedule(home, &draft_id);
    assert_eq!(send_after, None, "a denied draft must never be queued");
    assert_eq!(status, "draft");
    assert_eq!(
        send_policy_events(home, &agent_id),
        vec!["send_policy.denied".to_string()]
    );
}

#[test]
fn send_draft_allowlisted_admits_listed_recipient() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, agent_id) = create_agent(home, "skippy");
    set_allowlisted_send_policy(home, "skippy", "ok@example.test");
    let draft_id = create_local_draft(home, "ok@example.test");

    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "send_draft",
        confirmed_send_draft(&draft_id),
    );

    // Admitted by the stored allowlist, then the default outbox cooldown queues it.
    assert!(!is_error, "a listed recipient must be admitted: {payload}");
    assert_eq!(payload["status"], "scheduled", "{payload}");
    assert_eq!(payload["draft_id"], draft_id.as_str(), "{payload}");
    let (send_after, _status) = draft_schedule(home, &draft_id);
    assert!(
        send_after.is_some(),
        "an admitted draft queues for the sweep"
    );
    assert_eq!(
        send_policy_events(home, &agent_id),
        vec!["send_policy.allowed".to_string()],
        "the policy itself must admit the recipient"
    );
}

#[test]
fn send_draft_denied_decision_never_queues() {
    // A recipient that cannot be parsed is a different denial than an unlisted
    // one; every denial must stop the send the same way.
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _agent_id) = create_agent(home, "skippy");
    set_allowlisted_send_policy(home, "skippy", "ok@example.test");
    let draft_id = create_local_draft(home, "not-an-address");

    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "send_draft",
        confirmed_send_draft(&draft_id),
    );

    assert!(is_error, "a policy denial is a tool error: {payload}");
    assert_eq!(payload["status"], "denied", "{payload}");
    assert_eq!(
        payload["error"]["code"], "send_recipient_parse_failed",
        "{payload}"
    );
    let (send_after, status) = draft_schedule(home, &draft_id);
    assert_eq!(send_after, None, "a denied draft must never be queued");
    assert_eq!(status, "draft");
}

// ── Send authority comes from the agent's policy ────────────────────

/// Drafts waiting in the outbox for the scheduled-send sweep.
fn queued_draft_count(home: &std::path::Path) -> i64 {
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    db.conn()
        .query_row(
            "SELECT COUNT(*) FROM drafts WHERE send_after IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .expect("count queued drafts")
}

/// Record a human approval of the draft's current revision, as the dashboard
/// approve action does.
fn approve_draft(home: &std::path::Path, draft_id: &str) {
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    let draft = db
        .get_draft(draft_id)
        .expect("read draft")
        .expect("draft exists");
    db.record_draft_human_approval(
        draft_id,
        draft.revision,
        "human:dashboard",
        &chrono::Utc::now().to_rfc3339(),
    )
    .expect("record human approval");
}

fn bump_draft_revision(home: &std::path::Path, draft_id: &str) {
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    db.conn()
        .execute(
            "UPDATE drafts SET text_content = 'edited', revision = revision + 1 WHERE id = ?1",
            [draft_id],
        )
        .expect("edit draft");
}

#[test]
fn tool_allow_recipient_ignored() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _agent_id) = create_agent(home, "skippy");
    set_allowlisted_send_policy(home, "skippy", "ok@example.test");

    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "send",
        json!({
            "to": "stranger@example.test",
            "subject": "hi",
            "body": "x",
            "attributes": ["informational"],
            "send_mode": "allowlisted-send",
            "allow_recipient": ["stranger@example.test"]
        }),
    );

    assert!(is_error, "the tool's allowlist must not admit: {payload}");
    assert_eq!(payload["status"], "denied", "{payload}");
    assert_eq!(
        payload["error"]["code"], "send_recipient_not_allowlisted",
        "{payload}"
    );
    assert_eq!(queued_draft_count(home), 0, "nothing may reach the outbox");
}

#[test]
fn tool_confirm_send_does_not_confirm() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    make_send_only(home);
    let (token, _agent_id) = create_agent(home, "skippy");
    set_policy(home, "skippy", "send", "confirm-send");

    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "send",
        json!({
            "to": "a@b.test",
            "subject": "hi",
            "body": "x",
            "attributes": ["informational"],
            "send_mode": "confirm-send",
            "confirm_send": true
        }),
    );

    assert!(!is_error, "an unconfirmed send becomes a draft: {payload}");
    assert_eq!(payload["status"], "drafted", "{payload}");
    assert_eq!(payload["sent"], false, "{payload}");
    assert_eq!(queued_draft_count(home), 0, "nothing may reach the outbox");
}

#[test]
fn confirm_ceiling_drafts_with_approval_hint() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    make_send_only(home);
    let (token, _agent_id) = create_agent(home, "skippy");
    set_policy(home, "skippy", "send", "confirm-send");

    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "send",
        json!({
            "to": "a@b.test",
            "subject": "hi",
            "body": "x",
            "attributes": ["informational"],
            "send_mode": "autonomous-send"
        }),
    );

    assert!(!is_error, "a confirm-send ceiling drafts: {payload}");
    assert_eq!(payload["status"], "drafted", "{payload}");
    assert_eq!(payload["send_mode"], "confirm-send", "{payload}");
    assert_eq!(
        payload["confirmation"],
        json!({"required": "human_approval", "surface": "dashboard"}),
        "{payload}"
    );
    let draft_id = payload["draft_id"].as_str().expect("draft id");
    let (send_after, status) = draft_schedule(home, draft_id);
    assert_eq!(send_after, None, "the draft waits for a human");
    assert_eq!(
        status, "pending_review",
        "where the dashboard offers Approve"
    );
}

/// Approve a draft the way a person does: the dashboard offers Approve only
/// while the draft waits for review, for the revision on screen.
fn approve_on_dashboard(home: &std::path::Path, draft_id: &str) {
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    let draft = db
        .get_draft(draft_id)
        .expect("read draft")
        .expect("draft exists");
    assert_eq!(
        draft.status.as_str(),
        "pending_review",
        "the dashboard offers Approve only for a draft waiting for review"
    );
    db.approve_draft_revision(
        draft_id,
        draft.revision,
        "human:dashboard",
        &chrono::Utc::now().to_rfc3339(),
    )
    .expect("approve");
}

#[test]
fn a_person_can_approve_what_a_confirm_send_agent_sent() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    make_send_only(home);
    let (token, _agent_id) = create_agent(home, "skippy");
    set_policy(home, "skippy", "send", "confirm-send");

    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "send",
        json!({
            "to": "a@b.test",
            "subject": "hi",
            "body": "x",
            "attributes": ["informational"],
            "send_mode": "confirm-send"
        }),
    );
    assert!(!is_error, "{payload}");
    let draft_id = payload["draft_id"].as_str().expect("draft id");

    approve_on_dashboard(home, draft_id);
    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "send_draft",
        confirmed_send_draft(draft_id),
    );
    assert!(!is_error, "the approved revision may be sent: {payload}");
    assert_eq!(payload["status"], "scheduled", "{payload}");
}

#[test]
fn a_denied_send_draft_asks_for_the_approval_it_needs() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _agent_id) = create_agent(home, "skippy");
    set_policy(home, "skippy", "send", "confirm-send");
    let send = |draft_id: &str| {
        tool_call(
            home,
            Some(&token),
            "send_draft",
            confirmed_send_draft(draft_id),
        )
    };

    // A draft nobody has reviewed, then one edited after its approval.
    let draft_id = create_local_draft(home, "a@b.test");
    let (payload, is_error) = send(&draft_id);
    assert!(is_error, "{payload}");
    approve_on_dashboard(home, &draft_id);
    bump_draft_revision(home, &draft_id);
    let (payload, is_error) = send(&draft_id);
    assert!(is_error, "the edit needs a new approval: {payload}");

    approve_on_dashboard(home, &draft_id);
    let (payload, is_error) = send(&draft_id);
    assert!(!is_error, "the approved edit may be sent: {payload}");
    assert_eq!(payload["status"], "scheduled", "{payload}");
}

#[test]
fn send_draft_confirm_requires_current_human_approval() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _agent_id) = create_agent(home, "skippy");
    set_policy(home, "skippy", "send", "confirm-send");

    let approved = create_local_draft(home, "a@b.test");
    approve_draft(home, &approved);
    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "send_draft",
        confirmed_send_draft(&approved),
    );
    assert!(!is_error, "an approved revision may be sent: {payload}");
    assert_eq!(payload["status"], "scheduled", "{payload}");
    assert!(draft_schedule(home, &approved).0.is_some());

    let edited = create_local_draft(home, "a@b.test");
    approve_draft(home, &edited);
    bump_draft_revision(home, &edited);
    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "send_draft",
        confirmed_send_draft(&edited),
    );
    assert!(is_error, "an edit after approval must be denied: {payload}");
    assert_eq!(payload["status"], "denied", "{payload}");
    assert_eq!(
        payload["error"]["code"], "send_confirmation_required",
        "{payload}"
    );
    assert_eq!(
        payload["confirmation"],
        json!({"required": "human_approval", "surface": "dashboard"}),
        "{payload}"
    );
    let (send_after, status) = draft_schedule(home, &edited);
    assert_eq!(send_after, None, "a denied draft must never be queued");
    assert_eq!(status, "pending_review", "it waits for the new approval");
}

#[test]
fn anonymous_send_keeps_tool_confirm_and_allowlist() {
    // The explicit unsafe anonymous override has no agent policy, so the
    // caller's own confirm_send and allow_recipient still apply.
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);

    let (payload, is_error) = tool_call(
        home,
        None,
        "send",
        json!({
            "to": "a@b.test",
            "subject": "hi",
            "body": "x",
            "attributes": ["informational"],
            "send_mode": "confirm-send",
            "confirm_send": true
        }),
    );
    assert!(!is_error, "{payload}");
    assert_eq!(payload["status"], "queued", "{payload}");

    let (payload, is_error) = tool_call(
        home,
        None,
        "send",
        json!({
            "to": "c@d.test",
            "subject": "hi again",
            "body": "y",
            "attributes": ["informational"],
            "send_mode": "allowlisted-send",
            "allow_recipient": ["c@d.test"]
        }),
    );
    assert!(!is_error, "{payload}");
    assert_eq!(payload["status"], "queued", "{payload}");
}

/// A send_draft whose earlier attempt may have been delivered returns
/// `status: "delivery_uncertain"` as a normal result, as the CLI exits 0: the
/// agent must read `status` and must not treat the draft as sent.
#[test]
fn mcp_send_draft_reports_an_unknown_outcome_as_a_result() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let draft_id = create_local_draft(home, "a@b.test");
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    db.conn()
        .execute(
            "UPDATE drafts SET status = 'delivery_uncertain' WHERE id = ?1",
            [&draft_id],
        )
        .expect("park draft");

    let (payload, is_error) = tool_call(
        home,
        None,
        "send_draft",
        json!({
            "draft_id": draft_id,
            "attributes": ["informational"],
            "confirm_send": true,
            "send_now": true,
            "confirm_send_now": true
        }),
    );
    assert!(!is_error, "expected a non-error result: {payload}");
    assert_eq!(payload["status"], "delivery_uncertain", "{payload}");
    assert_eq!(payload["retryable"], false, "{payload}");
    assert_eq!(payload["error"]["code"], "delivery_uncertain", "{payload}");
    assert_eq!(payload["draft_id"], draft_id.as_str(), "{payload}");
}

// ── Wave 3 tools: bulk / thread / rules / watch / snooze ────────────

/// Set a policy with an explicit allow-actions list (comma-separated).
fn set_policy_actions(home: &std::path::Path, name: &str, actions: &str) {
    set_policy(home, name, actions, "draft-only");
}

#[test]
fn mcp_bulk_denied_when_policy_lacks_underlying_action() {
    // The bulk tool requires BOTH the coarse `bulk` action AND the underlying
    // single action. An agent with `bulk` but not `delete` must be denied a bulk
    // delete before any IMAP work, with a stable denial code.
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _id) = create_agent(home, "skippy");
    set_policy_actions(home, "skippy", "bulk"); // no `delete`

    let (payload, is_error) = tool_call(
        home,
        Some(&token),
        "bulk",
        json!({ "op": "delete", "uids": [1, 2], "folder": "INBOX", "confirm": true }),
    );
    assert!(is_error, "bulk missing underlying action must be denied");
    assert_eq!(payload["code"], "agent_policy_denied_action");
}

#[test]
fn mcp_bulk_allowed_with_both_actions_reaches_execution() {
    // With both `bulk` and `delete` allowed, the two-action gate passes; the call
    // proceeds past authorization (and then fails at the offline IMAP connect —
    // proving it cleared policy rather than being denied).
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _id) = create_agent(home, "skippy");
    set_policy_actions(home, "skippy", "bulk,delete");

    let (payload, _is_error) = tool_call(
        home,
        Some(&token),
        "bulk",
        json!({ "op": "delete", "uids": [1], "folder": "INBOX", "confirm": true }),
    );
    // It must NOT be a policy denial (it cleared the two-action gate).
    assert_ne!(
        payload["code"], "agent_policy_denied_action",
        "bulk with both actions must clear the gate: {payload}"
    );
}

#[test]
fn mcp_rules_run_default_dry_run_authorizes_under_rules_read() {
    // rules_run defaults dry_run=true and must authorize under rules.read. An
    // agent holding only rules.read must NOT be denied (it clears policy, then
    // fails at the offline IMAP connect).
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _id) = create_agent(home, "skippy");
    set_policy_actions(home, "skippy", "rules.read");

    let (payload, _is_error) = tool_call(home, Some(&token), "rules_run", json!({}));
    assert_ne!(
        payload["code"], "agent_policy_denied_action",
        "default dry-run rules_run must authorize under rules.read: {payload}"
    );
}

#[test]
fn mcp_rules_run_real_run_requires_rules_run_action() {
    // A real run (dry_run:false) escalates to the rules.run action. An agent with
    // only rules.read must be denied.
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _id) = create_agent(home, "skippy");
    set_policy_actions(home, "skippy", "rules.read");

    let (payload, is_error) =
        tool_call(home, Some(&token), "rules_run", json!({ "dry_run": false }));
    assert!(is_error, "real rules_run without rules.run must be denied");
    assert_eq!(payload["code"], "agent_policy_denied_action");
}

/// Contact tags decide which rules match a sender (`ContactHasTag`), so the
/// contacts tool's writes need `contacts.write`. `contacts.read` lists and
/// shows only.
#[test]
fn mcp_contact_writes_need_contacts_write() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _id) = create_agent(home, "skippy");
    let contacts = |arguments: Value| tool_call(home, Some(&token), "contacts", arguments);
    let writes = [
        json!({ "action": "add", "email": "a@b.test", "tag": "vip" }),
        json!({ "action": "tag", "email": "a@b.test", "tag": "friend" }),
        json!({ "action": "untag", "email": "a@b.test", "tag": "vip" }),
    ];

    set_policy_actions(home, "skippy", "contacts.read");
    for write in &writes {
        let (payload, is_error) = contacts(write.clone());
        assert!(is_error, "contacts.read must not allow {write}: {payload}");
        assert_eq!(payload["code"], "agent_policy_denied_action", "{payload}");
    }
    let (listed, is_error) = contacts(json!({ "action": "list" }));
    assert!(!is_error, "contacts.read lists: {listed}");
    assert_eq!(listed, json!([]), "a refused add wrote nothing");

    set_policy_actions(home, "skippy", "contacts.read,contacts.write");
    for write in &writes {
        let (payload, is_error) = contacts(write.clone());
        assert!(!is_error, "contacts.write allows {write}: {payload}");
    }

    set_policy_actions(home, "skippy", "contacts.read");
    let (shown, is_error) = contacts(json!({ "action": "show", "email": "a@b.test" }));
    assert!(!is_error, "contacts.read shows: {shown}");
    assert_eq!(shown["email"], "a@b.test", "{shown}");
    assert_eq!(shown["tags"], r#"["friend"]"#, "{shown}");

    // "*" (the default policy) still includes contact writes.
    set_policy_actions(home, "skippy", "*");
    let (payload, is_error) =
        contacts(json!({ "action": "untag", "email": "a@b.test", "tag": "friend" }));
    assert!(!is_error, "a \"*\" policy writes contacts: {payload}");
}

#[test]
fn mcp_watch_status_aggregate_is_denied_for_identity_bound_sessions() {
    // Delivery counts are aggregate diagnostics, so a restricted identity must
    // not authorize a default account and then observe every account's health.
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _id) = create_agent(home, "skippy");
    set_policy_actions(home, "skippy", "watch.read");

    let (payload, is_error) = tool_call(home, Some(&token), "watch_status", json!({}));
    assert!(is_error);
    assert_eq!(payload["code"], "agent_policy_account_required");
}

#[test]
fn mcp_snooze_list_requires_account_for_identity_bound_sessions() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _id) = create_agent(home, "skippy");
    set_policy_actions(home, "skippy", "snooze");

    let (payload, is_error) = tool_call(home, Some(&token), "snooze", json!({ "action": "list" }));
    assert!(is_error);
    assert_eq!(payload["code"], "agent_policy_account_required");
}

#[test]
fn mcp_thread_list_happy_path_returns_wrapped_array() {
    // thread list is DB-only (no IMAP). With inbox.read it returns the untrusted
    // trust envelope wrapping a (possibly empty) thread array.
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _id) = create_agent(home, "skippy");
    set_policy_actions(home, "skippy", "inbox.read");

    let (payload, is_error) = tool_call(home, Some(&token), "thread", json!({}));
    assert!(
        !is_error,
        "thread list happy path must not error: {payload}"
    );
    assert_eq!(payload["_envelope_trust"], "untrusted-content");
    assert!(
        payload["content"].is_array(),
        "wrapped thread list must be an array under content: {payload}"
    );
}

#[test]
fn contract_export_declares_wave3_tools_and_gates() {
    // The contract export must additively declare the 5 new tools, the bulk
    // two-action gate, the delete-confirm gate, and the revoked-token note (F4).
    let temp = tempfile::tempdir().expect("temp HOME");
    let output = Command::new(envelope_bin())
        .arg("contract")
        .env("HOME", temp.path())
        .env("ENVELOPE_HOME", temp.path())
        .output()
        .expect("run contract");
    assert!(output.status.success());
    let contract: Value = serde_json::from_slice(&output.stdout).expect("contract JSON");
    assert_eq!(contract["schema"], "envelope.agent_contract.v4");

    let map = &contract["agent_identity"]["tool_action_map"];
    assert_eq!(map["bulk"], "bulk");
    assert_eq!(map["thread"], "inbox.read");
    assert_eq!(map["rules_preview"], "rules.read");
    assert_eq!(map["rules_run"], "rules.run");
    assert_eq!(map["watch_status"], "watch.read");
    assert_eq!(map["snooze"], "snooze");
    assert_eq!(map["threat_show"], "inbox.read");

    let ai = &contract["agent_identity"];
    assert!(ai["bulk_two_action_gate"].is_string());
    assert!(
        ai["bulk_delete_confirmation"]
            .as_str()
            .unwrap_or_default()
            .contains("confirm")
    );
    assert!(
        ai["rules_run_dry_run_default"]
            .as_str()
            .unwrap_or_default()
            .contains("dry_run")
    );
    assert!(
        ai["revoked_token_session_persistence"]
            .as_str()
            .unwrap_or_default()
            .contains("next session start"),
        "F4 revoked-token note must document next-session-start semantics"
    );

    // All 5 new tools appear in the mcp_tools list too.
    let tools = contract["mcp_tools"].as_array().expect("mcp_tools array");
    for name in [
        "bulk",
        "thread",
        "rules_preview",
        "rules_run",
        "watch_status",
        "snooze",
    ] {
        assert!(
            tools.iter().any(|t| t["name"] == name),
            "mcp_tools must declare {name}"
        );
    }
}

// ── Attribution protocol journeys (envelope.attribution.v1) ──────────────
//
// These never send real email or spawn Governor: an unattributed/invalid
// request is refused before any side effect, and an attributed request reaches
// the local outbox queue (no SMTP). Anonymous MCP authorizes every tool; an
// autonomous-send request reaches the actual-send attribution precheck.

const RISK_KEYS: [&str; 5] = [
    "financial_content",
    "legal_content",
    "commitment_language",
    "has_pii",
    "uncited_claims",
];

#[test]
fn mcp_send_without_attributes_is_attributes_required_then_recovers() {
    let temp = tempfile::tempdir().expect("temp HOME");
    seed_account(temp.path());

    // Attempt 1: autonomous send, no attributes -> attributes_required.
    let (resp, is_error) = tool_call(
        temp.path(),
        None,
        "send",
        json!({
            "to": "stranger@acme.example",
            "subject": "Hello",
            "body": "hi there",
            "send_mode": "autonomous-send"
        }),
    );
    assert!(is_error, "unattributed send must be an error: {resp}");
    assert_eq!(resp["status"], "invalid");
    assert_eq!(resp["error"]["code"], "attributes_required");

    // Governor was never spawned (this is not governor_unavailable).
    let reason = resp["error"]["reason"].as_str().expect("reason string");
    assert!(
        reason.contains("attributes"),
        "names the parameter: {reason}"
    );
    assert!(
        reason.contains("governor_catalog"),
        "names the catalog: {reason}"
    );
    assert!(
        reason.contains("financial_content") || reason.contains("informational"),
        "names a concrete key: {reason}"
    );

    // The error carries a self-contained `--help`-quality `help` object across the
    // real MCP boundary: definition, both declaration syntaxes, contextual
    // examples, and every catalog-discovery pointer.
    let help = &resp["error"]["help"];
    assert!(
        help["what_are_attributes"].as_str().unwrap_or("").len() > 60,
        "plain-language definition of attributes"
    );
    assert!(
        help["syntax"]["cli"]
            .as_str()
            .unwrap_or("")
            .contains("--attr"),
        "CLI declaration syntax"
    );
    assert_eq!(
        help["syntax"]["mcp"]["field"], "attributes",
        "MCP field name"
    );
    assert_eq!(help["list_attributes"]["mcp_tool"], "governor_catalog");
    assert_eq!(
        help["list_attributes"]["cli"],
        "envelope governor catalog --json"
    );
    assert_eq!(
        help["list_attributes"]["skill"],
        "envelope-governor-attribution"
    );
    assert!(
        help["rules"]
            .as_array()
            .map(|r| r.len() >= 3)
            .unwrap_or(false)
    );

    // Examples: >=3 contextual suggestions, each with key/description/when, and at
    // least one risk key.
    let examples = help["examples"].as_array().expect("help.examples");
    assert!(examples.len() >= 3, "at least three contextual examples");
    for ex in examples {
        assert!(ex["key"].is_string());
        assert!(ex["description"].is_string());
        assert!(ex["when"].is_string());
    }
    assert!(
        examples
            .iter()
            .any(|s| RISK_KEYS.contains(&s["key"].as_str().unwrap_or(""))),
        "at least one risk key"
    );

    // The declared/rejected INPUT sets are echoed under error.attributes.
    assert!(resp["error"]["attributes"]["declared"].is_array());
    assert!(resp["error"]["attributes"]["rejected"].is_array());

    // No score/weight/threshold leaks anywhere in the payload.
    let whole = serde_json::to_string(&resp).unwrap();
    for banned in ["\"score\"", "weight", "threshold"] {
        assert!(!whole.contains(banned), "payload leaked {banned}");
    }

    // Attempt 2: declare a true fact -> reaches the outbox queue (no SMTP).
    let (resp2, is_error2) = tool_call(
        temp.path(),
        None,
        "send",
        json!({
            "to": "stranger@acme.example",
            "subject": "Hello",
            "body": "hi there",
            "attributes": ["informational"],
            "send_mode": "autonomous-send"
        }),
    );
    assert!(!is_error2, "attributed send should proceed: {resp2}");
    assert_eq!(resp2["status"], "queued");
    assert!(resp2["draft_id"].is_string());

    // Gap 3: a SUCCESSFUL (queued) result carries the additive `attribution`
    // block. The real Governor decision runs later at the sweep, so governor is
    // null and governor_decision_pending marks the deferral; a build without the
    // `governor` feature reports the off verdict instead. No score ever.
    let attribution = &resp2["attribution"];
    assert_eq!(attribution["attribution_state"], "attributed");
    assert_eq!(attribution["protocol"], "envelope.attribution.v1");
    assert_eq!(attribution["catalog"], "envelope");
    assert!(
        attribution["declared_attrs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a == "informational")
    );
    assert!(attribution["governor_attrs"].is_array());
    assert!(attribution.get("accepted_redundant").is_some());
    assert!(attribution.get("rejected_attrs").is_some());
    #[cfg(feature = "governor")]
    {
        assert_eq!(
            attribution["governor"],
            Value::Null,
            "verdict deferred to sweep"
        );
        assert!(attribution.get("governor_decision_pending").is_some());
    }
    #[cfg(not(feature = "governor"))]
    {
        assert_eq!(
            attribution["governor"],
            json!({"decision": "disabled", "route": null, "mode": "off"}),
            "a build without the governor feature says the send is not scored"
        );
        assert!(attribution.get("governor_decision_pending").is_none());
    }
    assert!(
        !serde_json::to_string(attribution)
            .unwrap()
            .contains("\"score\"")
    );
}

#[test]
fn mcp_stateless_attribution_failure_never_claims_a_draft_was_parked() {
    // Gap 2: a direct/stateless send that fails attribution created no draft, so
    // its response must be idempotent to retry and must NOT claim any parking.
    let temp = tempfile::tempdir().expect("temp HOME");
    seed_account(temp.path());

    let (resp, is_error) = tool_call(
        temp.path(),
        None,
        "send",
        json!({
            "to": "stranger@acme.example",
            "subject": "Hello",
            "body": "hi there",
            "send_mode": "autonomous-send"
        }),
    );
    assert!(is_error);
    assert_eq!(resp["error"]["code"], "attributes_required");
    // Idempotent, and honest: no draft, nothing sent, nothing parked.
    assert_eq!(resp["error"]["recovery"]["retry"]["idempotent"], true);
    let note = resp["error"]["recovery"]["retry"]["note"]
        .as_str()
        .unwrap_or_default();
    assert!(
        note.contains("nothing was sent or created"),
        "note must affirm nothing was created: {note}"
    );
    let whole = serde_json::to_string(&resp).unwrap();
    assert!(
        !whole.contains("attribution_exhausted") && !whole.contains("pending_review"),
        "a stateless failure must not claim a draft was parked: {whole}"
    );
}

// Needs a Governor block, which only a `--features governor` build can produce.
#[cfg(all(unix, feature = "governor"))]
#[test]
fn mcp_stateless_immediate_review_never_claims_a_draft_was_parked() {
    // Block 4: a direct/stateless immediate send (send_now + confirm_send_now,
    // no draft) that Governor routes to REVIEW created and parked nothing. Its
    // recovery must say so and must NOT link a nonexistent pending_review draft.
    let temp = tempfile::tempdir().expect("temp HOME");
    seed_account(temp.path());
    let gov = write_mock_governor(temp.path(), "review");

    let (resp, is_error) = tool_call_env(
        temp.path(),
        None,
        "send",
        json!({
            "to": "stranger@acme.example",
            "subject": "Hello",
            "body": "hi there",
            "attributes": ["informational"],
            "send_mode": "autonomous-send",
            "send_now": true,
            "confirm_send_now": true
        }),
        &[
            ("ENVELOPE_GOVERNOR_MODE", "required"),
            ("ENVELOPE_GOVERNOR_BIN", gov.to_str().unwrap()),
        ],
    );
    assert!(is_error, "the locked SMTP gate blocks the send: {resp}");
    assert_eq!(resp["status"], "blocked");
    let whole = serde_json::to_string(&resp).unwrap();
    assert!(
        !whole.contains("pending_review"),
        "must not link a nonexistent parked draft: {whole}"
    );
    // Nothing was created: no draft rows exist.
    let db = envelope_email_store::Database::open(&db_path(temp.path())).expect("open db");
    let draft_count: i64 = db
        .conn()
        .query_row("SELECT COUNT(*) FROM drafts", [], |r| r.get(0))
        .expect("count drafts");
    assert_eq!(draft_count, 0, "a stateless review must create no draft");
}

// Needs a Governor block, which only a `--features governor` build can produce.
#[cfg(all(unix, feature = "governor"))]
#[test]
fn mcp_draft_backed_immediate_review_does_not_falsely_park() {
    // Block 4: a draft-backed immediate send (send_draft) that Governor reviews
    // releases the draft back to `draft` (the claim guard), it is NOT parked. The
    // recovery must not falsely claim a pending_review park.
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _agent_id) = create_agent(home, "skippy");
    set_policy(home, "skippy", "send", "autonomous-send");
    let draft_id = create_local_draft(home, "stranger@acme.example");
    let gov = write_mock_governor(home, "review");

    let (resp, is_error) = tool_call_env(
        home,
        Some(&token),
        "send_draft",
        json!({
            "draft_id": draft_id,
            "confirm_send": true,
            "send_now": true,
            "confirm_send_now": true,
            "attributes": ["informational"]
        }),
        &[
            ("ENVELOPE_GOVERNOR_MODE", "required"),
            ("ENVELOPE_GOVERNOR_BIN", gov.to_str().unwrap()),
        ],
    );
    assert!(is_error, "the locked SMTP gate blocks the send: {resp}");
    assert_eq!(resp["status"], "blocked");
    let whole = serde_json::to_string(&resp).unwrap();
    assert!(
        !whole.contains("pending_review"),
        "an unparked draft-backed review must not claim a pending_review park: {whole}"
    );
    // The draft is back at `draft` status (released, not parked/consumed).
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    let status: String = db
        .conn()
        .query_row(
            "SELECT status FROM drafts WHERE id = ?1",
            [&draft_id],
            |r| r.get(0),
        )
        .expect("draft status");
    assert_eq!(
        status, "draft",
        "reviewed draft returns to draft, not parked"
    );
}

#[test]
fn mcp_send_typo_is_attributes_invalid_then_corrected() {
    let temp = tempfile::tempdir().expect("temp HOME");
    seed_account(temp.path());

    let (resp, is_error) = tool_call(
        temp.path(),
        None,
        "send",
        json!({
            "to": "stranger@acme.example",
            "subject": "Hello",
            "body": "hi",
            "attributes": ["informationl"],
            "send_mode": "autonomous-send"
        }),
    );
    assert!(is_error);
    assert_eq!(resp["error"]["code"], "attributes_invalid");
    // Rejected keys + per-key reason + nearest suggestion live in the obvious
    // error.attributes.rejected structure.
    let rejected = resp["error"]["attributes"]["rejected"]
        .as_array()
        .expect("attributes.rejected");
    assert!(rejected.iter().any(|r| {
        r["key"] == "informationl"
            && r["code"] == "unknown_attribute"
            && r["did_you_mean"]
                .as_array()
                .map(|d| d.iter().any(|k| k == "informational"))
                .unwrap_or(false)
    }));
    // The caller's declared input is echoed, and the same help affordances apply.
    assert!(
        resp["error"]["attributes"]["declared"]
            .as_array()
            .map(|d| d.iter().any(|k| k == "informationl"))
            .unwrap_or(false)
    );
    assert!(
        !resp["error"]["help"]["examples"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Corrected retry queues.
    let (resp2, is_error2) = tool_call(
        temp.path(),
        None,
        "send",
        json!({
            "to": "stranger@acme.example",
            "subject": "Hello",
            "body": "hi",
            "attributes": ["informational"],
            "send_mode": "autonomous-send"
        }),
    );
    assert!(!is_error2, "corrected retry should queue: {resp2}");
    assert_eq!(resp2["status"], "queued");
}

#[test]
fn mcp_self_asserted_tyler_approved_is_attestation_required() {
    let temp = tempfile::tempdir().expect("temp HOME");
    seed_account(temp.path());

    let (resp, is_error) = tool_call(
        temp.path(),
        None,
        "send",
        json!({
            "to": "stranger@acme.example",
            "subject": "Hello",
            "body": "hi",
            "attributes": ["tyler_approved", "informational"],
            "send_mode": "autonomous-send"
        }),
    );
    assert!(is_error);
    assert_eq!(resp["error"]["code"], "attributes_invalid");
    let rejected = resp["error"]["attributes"]["rejected"].as_array().unwrap();
    assert!(
        rejected
            .iter()
            .any(|r| r["key"] == "tyler_approved" && r["code"] == "attestation_required"),
        "self-asserted attestation must be rejected: {resp}"
    );
    // The attestation key never reaches Governor: the whole request is invalid and
    // Governor is never spawned, so no Governor decision block is emitted.
    assert_eq!(resp["status"], "invalid");
    assert!(
        resp["error"].get("governor").is_none(),
        "attestation must never reach Governor: {resp}"
    );
}

#[test]
fn mcp_governor_catalog_is_always_allowed_and_weight_free() {
    let temp = tempfile::tempdir().expect("temp HOME");
    seed_account(temp.path());

    // A restricted agent (no send, read-only) can still discover the catalog.
    let (token, _id) = create_agent(temp.path(), "reader");
    set_policy(temp.path(), "reader", "inbox.read", "draft-only");

    // Default: the compact declarable projection, equally weight-free.
    let (compact, is_error) = tool_call(temp.path(), Some(&token), "governor_catalog", json!({}));
    assert!(
        !is_error,
        "governor_catalog must be always allowed: {compact}"
    );
    assert_eq!(compact["protocol"], "envelope.attribution.v1");
    assert_eq!(compact["provenance"], "declarable");
    assert_eq!(compact["attributes"].as_array().unwrap().len(), 9);
    let text = serde_json::to_string(&compact).unwrap();
    assert!(!text.contains("weight"));
    assert!(!text.contains("\"score\""));
    assert!(!text.contains("threshold"));
    assert!(!text.contains("tyler_approved"));

    let (resp, is_error) = tool_call(
        temp.path(),
        Some(&token),
        "governor_catalog",
        json!({"full": true}),
    );
    assert!(!is_error, "governor_catalog must be always allowed: {resp}");
    assert_eq!(resp["protocol"], "envelope.attribution.v1");
    assert_eq!(resp["catalog_version"], 1);
    assert_eq!(resp["attributes"].as_array().unwrap().len(), 34);

    // No weights/scores anywhere; provenance present; tyler_approved is attestation.
    let text = serde_json::to_string(&resp).unwrap();
    assert!(!text.contains("weight"));
    assert!(!text.contains("\"score\""));
    assert!(!text.contains("threshold"));
    let attrs = resp["attributes"].as_array().unwrap();
    assert!(attrs.iter().any(|a| a["provenance"] == "declarable"));
    assert!(
        attrs
            .iter()
            .any(|a| a["key"] == "tyler_approved" && a["provenance"] == "requires_attestation")
    );
}

#[test]
fn mcp_send_schema_attributes_enum_excludes_attestation_keys() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let mut child = spawn_mcp(temp.path());
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut stdout = BufReader::new(stdout);

    write_line(
        &mut stdin,
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}),
    );
    let _ = read_message(&mut stdout);
    write_line(
        &mut stdin,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    );
    let tools = read_message(&mut stdout);
    drop(stdin);
    child.wait().expect("wait mcp");

    let entries = tools["result"]["tools"].as_array().unwrap();
    let send = entries.iter().find(|t| t["name"] == "send").unwrap();
    let enum_vals = send["inputSchema"]["properties"]["attributes"]["items"]["enum"]
        .as_array()
        .expect("attributes enum");
    assert!(
        enum_vals.iter().any(|k| k == "financial_content"),
        "declarable keys present"
    );
    assert!(
        !enum_vals.iter().any(|k| k == "tyler_approved"),
        "attestation keys must be unrepresentable in the schema enum"
    );
    // The attributes schema itself carries no weight/score data.
    let attrs_schema =
        serde_json::to_string(&send["inputSchema"]["properties"]["attributes"]).unwrap();
    assert!(!attrs_schema.contains("\"score\""));
    assert!(!attrs_schema.contains("weight"));
}

#[test]
fn cli_send_without_attr_is_canonical_error_with_no_side_effect() {
    let temp = tempfile::tempdir().expect("temp HOME");
    seed_account(temp.path());

    // No --attr: attributes_required, nonzero exit, NO draft/SMTP/Governor side effect.
    let out = run_cli(
        temp.path(),
        &[
            "--json",
            "send",
            "--to",
            "stranger@acme.example",
            "--subject",
            "Hi",
            "--body",
            "hi",
        ],
        None,
    );
    assert!(
        !out.status.success(),
        "unattributed CLI send must exit nonzero"
    );
    let v: Value = serde_json::from_slice(&out.stdout).expect("json on stdout");
    assert_eq!(v["status"], "invalid");
    assert_eq!(v["error"]["code"], "attributes_required");
    assert!(!serde_json::to_string(&v).unwrap().contains("\"score\""));

    // No draft row was created (no side effect before the refusal).
    let db = envelope_email_store::Database::open(&db_path(temp.path())).expect("open db");
    let count: i64 = db
        .conn()
        .query_row("SELECT COUNT(*) FROM drafts", [], |r| r.get(0))
        .expect("count drafts");
    assert_eq!(
        count, 0,
        "no draft may be created on an attribution refusal"
    );

    // Retry with --attr: queues into the outbox (creates a draft, no SMTP).
    let out2 = run_cli(
        temp.path(),
        &[
            "--json",
            "send",
            "--to",
            "stranger@acme.example",
            "--subject",
            "Hi",
            "--body",
            "hi",
            "--attr",
            "informational",
        ],
        None,
    );
    assert!(
        out2.status.success(),
        "attributed CLI send should queue: {}",
        String::from_utf8_lossy(&out2.stdout)
    );
    let v2: Value = serde_json::from_slice(&out2.stdout).expect("json");
    assert_eq!(v2["status"], "queued");
}

#[test]
fn cli_send_without_attr_fails_closed_in_warn_mode_too() {
    // Warn mode softens only a Governor VERDICT; it never waives the attribution
    // precondition. An unattributed CLI send under ENVELOPE_GOVERNOR_MODE=warn
    // must still be refused with attributes_required and create no draft — the
    // exact "warn must not send unattributed bot mail" invariant.
    let temp = tempfile::tempdir().expect("temp HOME");
    seed_account(temp.path());

    let out = Command::new(envelope_bin())
        .args([
            "--json",
            "send",
            "--to",
            "stranger@acme.example",
            "--subject",
            "Hi",
            "--body",
            "hi",
        ])
        .env("HOME", temp.path())
        .env("ENVELOPE_HOME", temp.path())
        .env("ENVELOPE_GOVERNOR_MODE", "warn")
        .output()
        .expect("run envelope cli");

    assert!(
        !out.status.success(),
        "warn mode must still fail closed on a missing declaration: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let v: Value = serde_json::from_slice(&out.stdout).expect("json on stdout");
    assert_eq!(v["status"], "invalid");
    assert_eq!(v["error"]["code"], "attributes_required");

    // No draft may be created — warn must not silently queue an unattributed send.
    let db = envelope_email_store::Database::open(&db_path(temp.path())).expect("open db");
    let count: i64 = db
        .conn()
        .query_row("SELECT COUNT(*) FROM drafts", [], |r| r.get(0))
        .expect("count drafts");
    assert_eq!(
        count, 0,
        "warn must not create a draft for an unattributed send"
    );
}

#[test]
fn cli_governor_catalog_prints_weight_free_projection() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let out = run_cli(temp.path(), &["--json", "governor", "catalog"], None);
    assert!(out.status.success(), "governor catalog --json must succeed");
    let v: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(v["protocol"], "envelope.attribution.v1");
    assert_eq!(v["attributes"].as_array().unwrap().len(), 34);
    let text = serde_json::to_string(&v).unwrap();
    assert!(!text.contains("weight"));
    assert!(!text.contains("\"score\""));
}

// ── Contract parity: REAL handler output vs the PUBLISHED output schema ──
//
// The strongest anti-drift check: capture a real MCP `send` response and
// validate it against the output schema the running binary publishes via
// `envelope contract send`. Both sides are the real binary, so the schema can
// never silently diverge from what the handler actually emits.

fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "integer"
            } else {
                "number"
            }
        }
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn schema_type_admits(schema_type: &Value, actual: &str) -> bool {
    match schema_type {
        Value::String(s) => s == actual || (s == "number" && actual == "integer"),
        Value::Array(types) => types.iter().any(|t| schema_type_admits(t, actual)),
        _ => true,
    }
}

/// Every key of `value` must be declared in the schema (contract objects are
/// additionalProperties:false), and each present value's JSON type admitted by
/// the property `type`. Returns violations (empty = conforms).
fn schema_conformance_violations(schema: &Value, value: &Value) -> Vec<String> {
    let props = &schema["properties"];
    let mut errs = Vec::new();
    for (k, v) in value.as_object().expect("response must be a JSON object") {
        match props.get(k) {
            None => errs.push(format!("undeclared key `{k}`")),
            Some(prop) => {
                let actual = json_type_name(v);
                if prop.get("type").is_some() && !schema_type_admits(&prop["type"], actual) {
                    errs.push(format!(
                        "key `{k}` is {actual} but schema type is {}",
                        prop["type"]
                    ));
                }
            }
        }
    }
    errs
}

fn published_output_schema(home: &std::path::Path, surface: &str) -> Value {
    let out = run_cli(home, &["contract", "--surface", surface], None);
    assert!(
        out.status.success(),
        "envelope contract --surface {surface} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).expect("contract surface JSON");
    v["output_schema"].clone()
}

#[test]
fn real_send_responses_conform_to_published_contract_schema() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let (token, _agent_id) = create_agent(home, "skippy");
    // Autonomous ceiling so an attributed autonomous send reaches the outbox
    // queue (rather than being clamped to a draft).
    set_policy(home, "skippy", "send", "autonomous-send");

    let send_schema = published_output_schema(home, "send");

    // Real queued acceptance — the full success envelope, straight from the handler.
    let (queued, is_error) = tool_call(
        home,
        Some(&token),
        "send",
        json!({
            "to": "stranger@acme.example",
            "subject": "Hello",
            "body": "hi there",
            "attributes": ["informational"],
            "send_mode": "autonomous-send"
        }),
    );
    assert!(!is_error, "attributed send should proceed: {queued}");
    assert_eq!(queued["status"], "queued", "{queued}");
    let errs = schema_conformance_violations(&send_schema, &queued);
    assert!(
        errs.is_empty(),
        "real queued `send` response drifted from the published schema: {errs:?}\n{queued}"
    );

    // Real attribution refusal — the `{status, error}` envelope, straight from
    // the handler (unknown key → attributes_invalid).
    let (refusal, _is_error) = tool_call(
        home,
        Some(&token),
        "send",
        json!({
            "to": "stranger@acme.example",
            "subject": "Hello",
            "body": "hi there",
            "attributes": ["not_a_real_key"],
            "send_mode": "autonomous-send"
        }),
    );
    assert_eq!(refusal["status"], "invalid", "{refusal}");
    let errs = schema_conformance_violations(&send_schema, &refusal);
    assert!(
        errs.is_empty(),
        "real refusal `send` response drifted from the published schema: {errs:?}\n{refusal}"
    );
}

/// Put a fake `tailscale` first on PATH whose Serve status publishes the
/// dashboard on a tailnet host, so the real origin resolver in the MCP process
/// returns a tailnet origin. Returns the PATH value to hand the MCP server.
#[cfg(unix)]
fn fake_tailscale_path(dir: &std::path::Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    let script = dir.join("tailscale");
    std::fs::write(
        &script,
        r#"#!/bin/sh
if [ "$1" = serve ]; then
  printf '%s' '{"TCP":{"443":{"HTTPS":true}},"Web":{"leaky-host.example-tailnet.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:3141"}}}}}'
else
  printf '%s' '{"Self":{"DNSName":"leaky-host.example-tailnet.ts.net."}}'
fi
"#,
    )
    .expect("write fake tailscale");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        .expect("chmod fake tailscale");
    format!(
        "{}:{}",
        dir.display(),
        std::env::var("PATH").unwrap_or_default()
    )
}

/// MCP results reach third-party model providers. By default they carry no
/// dashboard link blocks and no tailnet origin anywhere (including top-level
/// URL fields such as a draft's `dashboard_url`), even when the host's
/// Tailscale Serve route is live. `include_ui_links: true` restores the links.
#[cfg(unix)]
#[test]
fn mcp_default_output_never_carries_a_tailnet_dashboard_origin() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let draft_id = create_local_draft(home, "a@b.test");
    let bin = tempfile::tempdir().expect("fake tailscale dir");
    let path = fake_tailscale_path(bin.path());
    let env = [("PATH", path.as_str())];

    for (tool, args) in [
        ("accounts", json!({})),
        ("get_draft", json!({"draft_id": draft_id})),
    ] {
        let (payload, is_error) = tool_call_env(home, None, tool, args.clone(), &env);
        assert!(!is_error, "{tool} failed: {payload}");
        let text = payload.to_string();
        assert!(
            !text.contains("ts.net"),
            "{tool}: default MCP output must not name the host's tailnet: {text}"
        );
        assert!(
            !text.contains("\"ui\""),
            "{tool}: default MCP output must omit ui blocks: {text}"
        );

        let mut linked_args = args;
        linked_args["include_ui_links"] = json!(true);
        let (linked, is_error) = tool_call_env(home, None, tool, linked_args, &env);
        assert!(!is_error, "{tool} with links failed: {linked}");
        let row = if linked.is_array() {
            &linked[0]
        } else {
            &linked
        };
        assert_eq!(
            row["ui"]["dashboard_url"], "https://leaky-host.example-tailnet.ts.net",
            "{tool}: include_ui_links keeps today's discovered links: {linked}"
        );
    }
}

/// Tool results are compact JSON: indentation is pure token cost for a model.
#[test]
fn mcp_tool_result_text_is_compact_json() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let mut child = spawn_mcp(temp.path());
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    write_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "governor_catalog", "arguments": {}}
        }),
    );
    let resp = read_message(&mut stdout);
    drop(stdin);
    child.wait().expect("wait mcp");

    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("tool result text");
    let parsed: Value = serde_json::from_str(text).expect("result text is JSON");
    assert_eq!(text, serde_json::to_string(&parsed).unwrap());
}

// ── Attachments and draft accounts over MCP ─────────────────────────

fn server_hostname() -> String {
    hostname::get()
        .expect("hostname")
        .to_string_lossy()
        .into_owned()
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn draft_only_send(subject: &str) -> Value {
    json!({
        "to": "a@b.test",
        "subject": subject,
        "body": "x",
        "attributes": ["informational"]
    })
}

fn stored_attachments(home: &std::path::Path, draft_id: &str) -> Vec<Value> {
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    db.get_draft(draft_id)
        .expect("read draft")
        .expect("draft exists")
        .attachments
}

fn draft_count(home: &std::path::Path) -> i64 {
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    db.conn()
        .query_row("SELECT COUNT(*) FROM drafts", [], |r| r.get(0))
        .expect("count drafts")
}

/// The raw tool-result text of an error (`tool_call` keeps non-JSON text
/// under `_raw`).
fn error_text(payload: &Value) -> String {
    payload["_raw"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| payload.to_string())
}

#[test]
fn mcp_attach_content_stores_the_same_attachment_as_a_path() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    make_send_only(home);
    let file = home.join("report.pdf");
    std::fs::write(&file, b"%PDF-1.4 hello").expect("write attachment");

    let mut by_path = draft_only_send("by path");
    by_path["attach"] = json!([file.to_str().unwrap()]);
    let (path_result, is_error) = tool_call(home, None, "send", by_path);
    assert!(!is_error, "{path_result}");

    let mut by_content = draft_only_send("by content");
    by_content["attach_content"] =
        json!([{"filename": "report.pdf", "data_base64": b64(b"%PDF-1.4 hello")}]);
    let (content_result, is_error) = tool_call(home, None, "send", by_content);
    assert!(!is_error, "{content_result}");

    assert_eq!(content_result["attachments"], path_result["attachments"]);
    let from_path = stored_attachments(home, path_result["draft_id"].as_str().unwrap());
    let from_content = stored_attachments(home, content_result["draft_id"].as_str().unwrap());
    assert_eq!(from_path.len(), 1);
    assert_eq!(from_content, from_path);
}

#[test]
fn mcp_attach_content_refuses_bad_input_before_creating_anything() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);

    let mut bad_base64 = draft_only_send("bad base64");
    bad_base64["attach_content"] =
        json!([{"filename": "report.pdf", "data_base64": "not base64!"}]);
    let (payload, is_error) = tool_call(home, None, "send", bad_base64);
    assert!(is_error, "invalid base64 must be refused: {payload}");
    assert!(error_text(&payload).contains("base64"), "{payload}");

    let mut traversal = draft_only_send("traversal");
    traversal["attach_content"] =
        json!([{"filename": "../../etc/passwd", "data_base64": b64(b"x")}]);
    let (payload, is_error) = tool_call(home, None, "send", traversal);
    assert!(is_error, "a path in filename must be refused: {payload}");
    assert!(error_text(&payload).contains("bare file name"), "{payload}");

    assert_eq!(draft_count(home), 0, "no draft for a refused attachment");
}

#[test]
fn mcp_attachment_read_error_names_the_os_cause_and_the_server() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let missing = home.join("no-such-report.pdf");

    let mut args = draft_only_send("missing file");
    args["attach"] = json!([missing.to_str().unwrap()]);
    let (payload, is_error) = tool_call(home, None, "send", args);
    assert!(is_error, "{payload}");
    let text = error_text(&payload);
    assert!(text.contains(missing.to_str().unwrap()), "{text}");
    assert!(text.contains("No such file or directory"), "{text}");
    assert!(text.contains(&server_hostname()), "{text}");
}

/// Kills the MCP child if a test fails while the server is stuck.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A FIFO blocks inside `open()` until a writer appears, the same way macOS
/// privacy protection holds a read of ~/Downloads while it waits for consent.
#[cfg(unix)]
#[test]
fn mcp_blocked_attachment_read_times_out_and_the_server_keeps_answering() {
    use wait_timeout::ChildExt as _;

    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let fifo = home.join("blocked-report.pdf");
    let made = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("run mkfifo");
    assert!(made.success(), "mkfifo failed");

    let mut child = KillOnDrop(spawn_mcp(home));
    let mut stdin = child.0.stdin.take().expect("stdin");
    let stdout = child.0.stdout.take().expect("stdout");
    let (lines_tx, lines) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        let mut stdout = BufReader::new(stdout);
        loop {
            let mut line = String::new();
            match stdout.read_line(&mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    if lines_tx.send(line).is_err() {
                        return;
                    }
                }
            }
        }
    });

    let mut args = draft_only_send("blocked");
    args["attach"] = json!([fifo.to_str().unwrap()]);
    write_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "send", "arguments": args}
        }),
    );
    write_line(
        &mut stdin,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    );

    let first: Value = serde_json::from_str(
        &lines
            .recv_timeout(Duration::from_secs(30))
            .expect("the server stopped answering while the attachment read was blocked"),
    )
    .expect("first response JSON");
    assert_eq!(first["id"], 1);
    assert_eq!(first["result"]["isError"], true, "{first}");
    let text = first["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains(fifo.to_str().unwrap()), "{text}");
    assert!(text.contains(&server_hostname()), "{text}");
    assert!(text.contains("did not complete"), "{text}");

    let second: Value = serde_json::from_str(
        &lines
            .recv_timeout(Duration::from_secs(10))
            .expect("the next request was not answered"),
    )
    .expect("second response JSON");
    assert_eq!(second["id"], 2);
    assert!(second["result"]["tools"].is_array(), "{second}");

    // The read thread is still stuck in open(); the server must exit anyway.
    drop(stdin);
    let status = child
        .0
        .wait_timeout(Duration::from_secs(10))
        .expect("wait for mcp");
    assert!(
        status.is_some(),
        "the server did not exit after stdin closed"
    );
    assert_eq!(draft_count(home), 0);
}

/// Two accounts, both send-only so a draft edit stays local. The second one
/// is the non-default account. Returns (default_id, other_id).
fn seed_two_send_only_accounts(home: &std::path::Path) -> (String, String) {
    seed_account(home);
    let out = run_cli_with_stdin(
        home,
        &[
            "accounts",
            "add",
            "--skip-login-check",
            "--email",
            "other@example.test",
            "--password-stdin",
            "--smtp-host",
            "smtp.example.test",
            "--smtp-port",
            "587",
            "--imap-host",
            "imap.example.test",
            "--imap-port",
            "993",
            "--insecure-machine-key",
            "--json",
        ],
        None,
        "pw",
    );
    assert!(out.status.success(), "seed second account failed");
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    db.conn()
        .execute("UPDATE accounts SET imap_host = ''", [])
        .expect("make accounts send-only");
    db.conn()
        .execute(
            "UPDATE accounts SET created_at = '2999-01-01T00:00:00Z' WHERE username = 'other@example.test'",
            [],
        )
        .expect("make the second account non-default");
    let id_of = |email: &str| -> String {
        db.conn()
            .query_row(
                "SELECT id FROM accounts WHERE username = ?1",
                [email],
                |r| r.get(0),
            )
            .expect("account id")
    };
    let default_id = db
        .default_account()
        .expect("default account")
        .expect("one exists")
        .id;
    assert_eq!(default_id, id_of("test@example.test"));
    (default_id, id_of("other@example.test"))
}

fn draft_on(home: &std::path::Path, account_id: &str) -> String {
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    db.create_draft(
        account_id,
        "to@b.test",
        Some("before"),
        Some("x"),
        None,
        None,
        None,
        None,
        Some("cli"),
    )
    .expect("create draft")
    .id
}

fn draft_subject(home: &std::path::Path, draft_id: &str) -> Option<String> {
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    db.get_draft(draft_id)
        .expect("read draft")
        .expect("draft exists")
        .subject
}

#[test]
fn mcp_modify_draft_without_account_uses_the_drafts_own_account() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    let (_default_id, other_id) = seed_two_send_only_accounts(home);
    let draft_id = draft_on(home, &other_id);

    let (payload, is_error) = tool_call(
        home,
        None,
        "modify_draft",
        json!({"draft_id": draft_id, "subject": "after"}),
    );
    assert!(!is_error, "{payload}");
    assert_eq!(draft_subject(home, &draft_id).as_deref(), Some("after"));
}

#[test]
fn mcp_draft_tools_refuse_another_account_in_mcp_terms() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    let (_default_id, other_id) = seed_two_send_only_accounts(home);
    let draft_id = draft_on(home, &other_id);

    let (payload, is_error) = tool_call(
        home,
        None,
        "modify_draft",
        json!({"draft_id": draft_id, "subject": "after", "account": "test@example.test"}),
    );
    assert!(is_error, "{payload}");
    let text = error_text(&payload);
    assert!(text.contains("`account` parameter"), "{text}");
    assert!(!text.contains("--account"), "{text}");
    assert_eq!(draft_subject(home, &draft_id).as_deref(), Some("before"));

    let mut send = confirmed_send_draft(&draft_id);
    send["account"] = json!("test@example.test");
    let (payload, is_error) = tool_call(home, None, "send_draft", send);
    assert!(is_error, "{payload}");
    let text = error_text(&payload);
    assert!(text.contains("`account` parameter"), "{text}");
    assert!(!text.contains("--account"), "{text}");
    assert_eq!(
        draft_schedule(home, &draft_id).0,
        None,
        "nothing was queued"
    );
}

// ── Agent drafts land in the mailbox's Drafts folder ────────────────

/// Drop the account's mailbox. Draft-only sends then stay local, for tests of
/// send policy that must not depend on reaching IMAP.
fn make_send_only(home: &std::path::Path) {
    let db = envelope_email_store::Database::open(&db_path(home)).expect("open db");
    db.conn()
        .execute("UPDATE accounts SET imap_host = ''", [])
        .expect("make account send-only");
}

/// The local copy behind a draft id, as `get_draft` reports it.
fn draft_envelope(home: &std::path::Path, draft_id: &str) -> Value {
    let (draft, is_error) = tool_call(home, None, "get_draft", json!({"draft_id": draft_id}));
    assert!(!is_error, "{draft}");
    draft
}

/// A draft-only `send` saves its draft to the mailbox's Drafts folder, the way
/// `envelope draft create` does. When the mailbox cannot be reached the call
/// fails and says the draft exists only in Envelope.
#[test]
fn mcp_draft_only_send_reports_a_draft_the_mailbox_did_not_get() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let probe = imap_connection_probe(home);

    let mut args = draft_only_send("unreachable mailbox");
    args["attach_content"] = json!([{"filename": "notes.txt", "data_base64": b64(b"hello")}]);
    let (payload, is_error) = tool_call(home, None, "send", args);

    assert_eq!(
        probe.connected.recv_timeout(Duration::from_secs(5)),
        Ok(true),
        "a draft-only send must try to save the draft in the mailbox: {payload}"
    );
    assert!(
        is_error,
        "a draft the mailbox never got must not read as success: {payload}"
    );
    assert_eq!(payload["status"], "saved_locally", "{payload}");
    assert_eq!(
        payload["error"]["code"], "draft_not_in_mailbox",
        "{payload}"
    );
    let reason = payload["error"]["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("saved locally but not in the mailbox"),
        "{payload}"
    );

    let draft_id = payload["draft_id"].as_str().expect("draft_id");
    let draft = draft_envelope(home, draft_id);
    assert_eq!(draft["storage"]["local_only"], true, "{draft}");
    assert_eq!(
        draft["storage"]["sync_status_reason"], "mailbox_append_failed",
        "{draft}"
    );
    assert_eq!(stored_attachments(home, draft_id).len(), 1);
}

/// A send-only account has no mailbox, so its draft stays in Envelope and the
/// call succeeds.
#[test]
fn mcp_draft_only_send_on_a_send_only_account_stays_local() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    make_send_only(home);

    let (payload, is_error) = tool_call(home, None, "send", draft_only_send("send-only"));
    assert!(!is_error, "{payload}");
    assert_eq!(payload["status"], "drafted", "{payload}");

    let draft = draft_envelope(home, payload["draft_id"].as_str().expect("draft_id"));
    assert_eq!(draft["storage"]["local_only"], true, "{draft}");
    assert_eq!(draft["storage"]["imap_uid"], Value::Null, "{draft}");
    assert_eq!(
        draft["storage"]["sync_status_reason"],
        Value::Null,
        "{draft}"
    );
}

/// An edit the mailbox did not take is reported the same way: the local edit
/// stands and the call fails.
#[test]
fn mcp_modify_draft_reports_an_edit_the_mailbox_did_not_get() {
    let temp = tempfile::tempdir().expect("temp HOME");
    let home = temp.path();
    seed_account(home);
    let draft_id = create_local_draft(home, "a@b.test");
    let probe = imap_connection_probe(home);

    let (payload, is_error) = tool_call(
        home,
        None,
        "modify_draft",
        json!({"draft_id": draft_id, "subject": "edited"}),
    );

    assert_eq!(
        probe.connected.recv_timeout(Duration::from_secs(5)),
        Ok(true),
        "the edit must try to reach the mailbox: {payload}"
    );
    assert!(
        is_error,
        "an edit the mailbox never got must not read as success: {payload}"
    );
    assert_eq!(
        payload["error"]["code"], "draft_not_in_mailbox",
        "{payload}"
    );
    let reason = payload["error"]["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("saved locally but not in the mailbox"),
        "{payload}"
    );
    assert_eq!(draft_subject(home, &draft_id).as_deref(), Some("edited"));
    let draft = draft_envelope(home, &draft_id);
    assert_eq!(
        draft["storage"]["sync_status_reason"], "mailbox_append_failed",
        "{draft}"
    );
}
