use crate::herdr::{HerdrClient, HerdrError};
use serde_json::{Map, Value, json};
#[cfg(test)]
use std::path::Path;
use std::time::{Duration, Instant};

pub(crate) const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum SnapshotSource {
    Cache,
    Snapshot,
    Lists,
}

impl SnapshotSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::Snapshot => "snapshot",
            Self::Lists => "lists",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SnapshotResult {
    pub value: Value,
    pub source: SnapshotSource,
}

#[derive(Debug, Default)]
struct LiveCollections {
    workspaces: Option<Vec<Value>>,
    panes: Option<Vec<Value>>,
    agents: Option<Vec<Value>>,
}

pub fn fetch(client: &HerdrClient) -> Result<SnapshotResult, String> {
    fetch_until(client, Instant::now() + SNAPSHOT_TIMEOUT)
}

pub(crate) fn fetch_until(
    client: &HerdrClient,
    deadline: Instant,
) -> Result<SnapshotResult, String> {
    match client.call_with_deadline("session.snapshot", json!({}), deadline) {
        Ok(result) => {
            let raw = result.get("snapshot").cloned().unwrap_or(result);
            let value = reconcile_with_lists(client, raw, deadline);
            Ok(SnapshotResult {
                value,
                source: SnapshotSource::Snapshot,
            })
        }
        // A missing or refusing socket has no reachable server to ask for a
        // list either: retrying `workspace.list` would only spend a second
        // failed connect per backoff round. Report the transport error at once
        // and let the caller's own backoff decide when to try again.
        Err(snapshot_error) if transport_absent(&snapshot_error) || Instant::now() >= deadline => {
            Err(format!("session.snapshot unavailable: {snapshot_error}"))
        }
        Err(snapshot_error) => match assemble_from_lists(client, deadline) {
            Some(value) => Ok(SnapshotResult {
                value,
                source: SnapshotSource::Lists,
            }),
            None => Err(format!(
                "session.snapshot and list APIs unavailable: {snapshot_error}"
            )),
        },
    }
}

fn transport_absent(error: &HerdrError) -> bool {
    matches!(error.code.as_str(), "socket_missing" | "connection_refused")
}

/// Test-only evidence that the list fallback really ran for one socket path.
/// It is the second failed connect per backoff round that this module must not
/// spend when the socket is missing, so a test counts attempts for its own path
/// instead of matching error text (a process-wide counter would count other
/// tests' fixtures too).
#[cfg(test)]
pub(crate) fn list_fallback_attempts(socket: &Path) -> usize {
    let attempts = list_fallback_attempts_slot()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    attempts.get(socket).copied().unwrap_or(0)
}

#[cfg(test)]
fn list_fallback_attempts_slot()
-> &'static std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, usize>> {
    static SLOT: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, usize>>,
    > = std::sync::OnceLock::new();
    SLOT.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn reconcile_with_lists(client: &HerdrClient, snapshot: Value, deadline: Instant) -> Value {
    let mut output = snapshot.as_object().cloned().unwrap_or_default();
    let live = fetch_live_collections(client, deadline);
    replace_array(&mut output, "workspaces", live.workspaces);
    replace_array(&mut output, "panes", live.panes);
    replace_array(&mut output, "agents", live.agents);
    Value::Object(output)
}

fn assemble_from_lists(client: &HerdrClient, deadline: Instant) -> Option<Value> {
    #[cfg(test)]
    {
        let mut attempts = list_fallback_attempts_slot()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *attempts
            .entry(client.socket_path().to_path_buf())
            .or_insert(0) += 1;
    }
    let live = fetch_live_collections(client, deadline);
    let workspaces = live.workspaces?;
    let panes = live.panes.unwrap_or_default();
    let agents = live.agents.unwrap_or_default();

    if workspaces.is_empty() && panes.is_empty() && agents.is_empty() {
        return None;
    }

    Some(json!({
        "type": "assembled_from_lists",
        "workspaces": workspaces,
        "panes": panes,
        "agents": agents,
    }))
}

fn fetch_live_collections(client: &HerdrClient, deadline: Instant) -> LiveCollections {
    if Instant::now() >= deadline {
        return LiveCollections::default();
    }
    std::thread::scope(|scope| {
        let workspaces = scope.spawn(|| {
            client
                .call_with_deadline("workspace.list", json!({}), deadline)
                .ok()
                .and_then(|value| array_field(&value, "workspaces"))
        });
        let panes = scope.spawn(|| {
            client
                .call_with_deadline("pane.list", json!({}), deadline)
                .ok()
                .and_then(|value| array_field(&value, "panes"))
        });
        let agents = scope.spawn(|| {
            client
                .call_with_deadline("agent.list", json!({}), deadline)
                .ok()
                .and_then(|value| array_field(&value, "agents"))
        });

        LiveCollections {
            workspaces: workspaces.join().unwrap_or(None),
            panes: panes.join().unwrap_or(None),
            agents: agents.join().unwrap_or(None),
        }
    })
}

fn replace_array(output: &mut Map<String, Value>, key: &str, value: Option<Vec<Value>>) {
    if let Some(value) = value {
        output.insert(key.to_owned(), Value::Array(value));
    }
}

fn array_field(value: &Value, key: &str) -> Option<Vec<Value>> {
    value.get(key)?.as_array().cloned()
}

pub fn collection_count(snapshot: &Value, key: &str) -> usize {
    snapshot
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_snapshot_budget_skips_fallback_and_preserves_snapshot() {
        let socket = std::env::temp_dir().join("herdr-snapshot-expired-budget");
        let client = HerdrClient::new(socket.clone());
        let deadline = Instant::now();
        let error = fetch_until(&client, deadline).unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        assert_eq!(list_fallback_attempts(&socket), 0);
        let raw = json!({"panes": [{"pane_id":"p1"}]});
        assert_eq!(reconcile_with_lists(&client, raw.clone(), deadline), raw);
    }

    #[test]
    fn replaces_authoritative_live_collections() {
        let mut output = json!({
            "workspaces": [{"workspace_id": "stale"}],
            "panes": [{"pane_id": "old"}],
            "other": true
        })
        .as_object()
        .cloned()
        .unwrap();

        replace_array(
            &mut output,
            "workspaces",
            Some(vec![json!({"workspace_id": "w1"})]),
        );
        replace_array(&mut output, "panes", Some(Vec::new()));
        replace_array(&mut output, "agents", None);

        assert_eq!(output["workspaces"], json!([{"workspace_id": "w1"}]));
        assert_eq!(output["panes"], json!([]));
        assert!(output.get("agents").is_none());
        assert_eq!(output["other"], true);
    }

    #[test]
    fn counts_snapshot_collections() {
        let snapshot = json!({
            "workspaces": [{}, {}],
            "panes": [{}],
        });
        assert_eq!(collection_count(&snapshot, "workspaces"), 2);
        assert_eq!(collection_count(&snapshot, "panes"), 1);
        assert_eq!(collection_count(&snapshot, "agents"), 0);
    }
}
