pub mod fallback;
pub mod types;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use serde::Deserialize;

use crate::types::{HiveError, HiveResult};

pub use fallback::{
    discover_blood_binary, quantize_binary_words, rust_batch_cosine_i8, rust_batch_hamming,
    rust_rerank,
};
pub use types::*;

#[derive(Debug, Deserialize)]
struct HealthOutput {
    ok: bool,
    #[serde(default)]
    engine: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    blood_version: String,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    self_test_passed: bool,
}

struct DaemonProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl DaemonProcess {
    fn spawn(bin: &Path) -> HiveResult<Self> {
        let mut child = Command::new(bin)
            .arg("--daemon")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| HiveError::Storage(format!("failed to spawn blood daemon: {e}")))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| HiveError::Storage("blood daemon stdin unavailable".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| HiveError::Storage("blood daemon stdout unavailable".into()))?;
        Ok(Self { child, stdin, stdout: BufReader::new(stdout) })
    }

    fn send_line(&mut self, payload: &str) -> HiveResult<String> {
        self.stdin
            .write_all(payload.as_bytes())
            .and_then(|_| self.stdin.write_all(b"\n"))
            .and_then(|_| self.stdin.flush())
            .map_err(|e| HiveError::Storage(format!("blood daemon write failed: {e}")))?;
        let mut line = String::new();
        let n = self
            .stdout
            .read_line(&mut line)
            .map_err(|e| HiveError::Storage(format!("blood daemon read failed: {e}")))?;
        if n == 0 {
            return Err(HiveError::Storage("blood daemon closed stdout (EOF)".into()));
        }
        if line.len() > BLOOD_MAX_RESPONSE_BYTES {
            return Err(HiveError::Security(format!(
                "blood daemon response exceeded {BLOOD_MAX_RESPONSE_BYTES} bytes"
            )));
        }
        Ok(line)
    }

    fn shutdown(&mut self) {
        let _ = self.stdin.write_all(b"{\"cmd\":\"quit\",\"id\":0}\n");
        let _ = self.stdin.flush();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct BridgeInner {
    daemon: Option<DaemonProcess>,
    started_at: Instant,
    requests: u64,
    reranks: u64,
    batch_cosine_i8: u64,
    batch_hamming: u64,
    layouts: u64,
    fallback_calls: u64,
    errors: u64,
    total_latency_ms: f64,
    last_error: Option<String>,
    fallback_reason: Option<String>,
}

impl BridgeInner {
    fn new(fallback_reason: Option<String>) -> Self {
        Self {
            daemon: None,
            started_at: Instant::now(),
            requests: 0,
            reranks: 0,
            batch_cosine_i8: 0,
            batch_hamming: 0,
            layouts: 0,
            fallback_calls: 0,
            errors: 0,
            total_latency_ms: 0.0,
            last_error: None,
            fallback_reason,
        }
    }
}

pub struct BloodBridge {
    binary_path: Option<PathBuf>,
    binary_sha256: Option<String>,
    engine_name: String,
    engine_version: String,
    blood_compiler_version: String,
    protocol: String,
    self_test_passed: bool,
    next_id: AtomicU64,
    inner: Mutex<BridgeInner>,
}

fn run_health_check(bin: &Path) -> HiveResult<HealthOutput> {
    let out = Command::new(bin)
        .arg("--health")
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| HiveError::Storage(format!("spawn --health failed: {e}")))?;
    if !out.status.success() {
        return Err(HiveError::Storage(format!("--health exited with status {}", out.status)));
    }
    serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim())
        .map_err(|e| HiveError::Storage(format!("invalid --health json: {e}")))
}

impl BloodBridge {
    pub fn discover(explicit_bin: Option<&Path>) -> Self {
        let mut engine_name = "hive-blood-engine".to_string();
        let mut engine_version = "0.1.0".to_string();
        let mut blood_compiler_version = "blood 0.0.26".to_string();
        let mut protocol = BLOOD_PROTOCOL.to_string();
        let mut self_test_passed = false;
        let mut binary_sha256 = None;
        let mut fallback_reason = None;
        let mut verified_path = None;

        if let Some(path) = discover_blood_binary(explicit_bin) {
            binary_sha256 = fallback::compute_file_sha256(&path);
            match run_health_check(&path) {
                Ok(h) if h.ok && h.self_test_passed => {
                    if !h.engine.is_empty() { engine_name = h.engine; }
                    if !h.version.is_empty() { engine_version = h.version; }
                    if !h.blood_version.is_empty() { blood_compiler_version = format!("blood {}", h.blood_version); }
                    if !h.protocol.is_empty() { protocol = h.protocol; }
                    self_test_passed = true;
                    verified_path = Some(path);
                }
                Ok(h) => fallback_reason = Some(format!("blood health failed (ok={}, self_test={})", h.ok, h.self_test_passed)),
                Err(e) => fallback_reason = Some(format!("blood --health failed: {e}")),
            }
        } else {
            fallback_reason = Some("hive-blood-engine binary not found; using deterministic Rust fallback".into());
        }

        Self {
            binary_path: verified_path,
            binary_sha256,
            engine_name,
            engine_version,
            blood_compiler_version,
            protocol,
            self_test_passed,
            next_id: AtomicU64::new(1),
            inner: Mutex::new(BridgeInner::new(fallback_reason)),
        }
    }

    pub fn rust_only(reason: impl Into<String>) -> Self {
        Self {
            binary_path: None,
            binary_sha256: None,
            engine_name: "hive-blood-engine".into(),
            engine_version: "0.1.0".into(),
            blood_compiler_version: "blood 0.0.26".into(),
            protocol: BLOOD_PROTOCOL.into(),
            self_test_passed: false,
            next_id: AtomicU64::new(1),
            inner: Mutex::new(BridgeInner::new(Some(reason.into()))),
        }
    }

    pub fn is_blood_available(&self) -> bool {
        self.binary_path.is_some() && self.self_test_passed
    }

    pub fn binary_path(&self) -> Option<&Path> {
        self.binary_path.as_deref()
    }

    fn send_once(guard: &mut BridgeInner, bin: &Path, payload: &str) -> HiveResult<(String, f64)> {
        if guard.daemon.is_none() {
            guard.daemon = Some(DaemonProcess::spawn(bin)?);
        }
        let start = Instant::now();
        let line = guard.daemon.as_mut().unwrap().send_line(payload)?;
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        if elapsed_ms > BLOOD_RPC_TIMEOUT_MS as f64 {
            guard.daemon = None;
            return Err(HiveError::Storage(format!(
                "blood RPC exceeded {BLOOD_RPC_TIMEOUT_MS}ms timeout ({elapsed_ms:.2}ms)"
            )));
        }
        Ok((line, elapsed_ms))
    }

    fn rpc(&self, req_val: serde_json::Value) -> HiveResult<(serde_json::Value, f64)> {
        let bin = self
            .binary_path
            .as_deref()
            .ok_or_else(|| HiveError::Storage("blood binary unavailable".into()))?;
        let payload = serde_json::to_string(&req_val)?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|e| HiveError::Storage(format!("blood bridge mutex poisoned: {e}")))?;

        let (resp_line, elapsed_ms) = match Self::send_once(&mut guard, bin, &payload) {
            Ok(v) => v,
            Err(_) => {
                guard.daemon = None;
                match Self::send_once(&mut guard, bin, &payload) {
                    Ok(v) => v,
                    Err(e) => {
                        guard.errors += 1;
                        guard.last_error = Some(e.to_string());
                        return Err(e);
                    }
                }
            }
        };

        let parsed: serde_json::Value = serde_json::from_str(resp_line.trim())
            .map_err(|e| HiveError::Storage(format!("invalid blood JSON response: {e}")))?;
        if !parsed.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
            let err_msg = parsed
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown blood error")
                .to_string();
            guard.errors += 1;
            guard.last_error = Some(err_msg.clone());
            return Err(HiveError::Storage(err_msg));
        }
        guard.requests += 1;
        guard.total_latency_ms += elapsed_ms;
        Ok((parsed, elapsed_ms))
    }

    pub fn ping(&self) -> HiveResult<bool> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (resp, _) = self.rpc(serde_json::json!({"cmd": "ping", "id": id}))?;
        Ok(resp.get("pong").and_then(|v| v.as_bool()).unwrap_or(false))
    }

    pub fn daemon_stats(&self) -> HiveResult<serde_json::Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (resp, _) = self.rpc(serde_json::json!({"cmd": "stats", "id": id}))?;
        Ok(resp)
    }

    pub fn quit(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(mut proc) = guard.daemon.take() {
                proc.shutdown();
            }
        }
    }

    pub fn batch_hamming(
        &self,
        dims: u64,
        query: &[u64],
        docs: &[Vec<u64>],
        top_k: usize,
        prefer_blood: bool,
    ) -> (Vec<BloodHammingMatch>, &'static str) {
        if prefer_blood && self.is_blood_available() && !docs.is_empty() {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let req = serde_json::json!({
                "cmd": "batch_hamming", "id": id, "dims": dims,
                "query": query, "docs": docs, "top_k": top_k as u64,
            });
            if let Ok((resp, _)) = self.rpc(req) {
                if let Some(parsed) = resp.get("results").and_then(|v| serde_json::from_value(v.clone()).ok()) {
                    if let Ok(mut g) = self.inner.lock() { g.batch_hamming += 1; }
                    return (parsed, "blood");
                }
            }
        }
        if let Ok(mut g) = self.inner.lock() { g.fallback_calls += 1; }
        (rust_batch_hamming(dims, query, docs, top_k), "rust")
    }

    pub fn batch_cosine_i8(
        &self,
        query: &[i8],
        docs: &[Vec<i8>],
        prefer_blood: bool,
    ) -> (Vec<f64>, &'static str) {
        if prefer_blood && self.is_blood_available() && !docs.is_empty() {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let req = serde_json::json!({ "cmd": "batch_cosine_i8", "id": id, "query": query, "docs": docs });
            if let Ok((resp, _)) = self.rpc(req) {
                if let Some(parsed) = resp.get("scores").and_then(|v| serde_json::from_value(v.clone()).ok()) {
                    if let Ok(mut g) = self.inner.lock() { g.batch_cosine_i8 += 1; }
                    return (parsed, "blood");
                }
            }
        }
        if let Ok(mut g) = self.inner.lock() { g.fallback_calls += 1; }
        (rust_batch_cosine_i8(query, docs), "rust")
    }

    #[allow(clippy::too_many_arguments)]
    pub fn rerank(
        &self,
        query: &str,
        query_f64: &[f64],
        query_i8: &[i8],
        query_bin: &[u64],
        dims: u64,
        top_k: usize,
        weights: &BloodRerankWeights,
        candidates: &[BloodRerankCandidate],
        prefer_blood: bool,
    ) -> (Vec<BloodRankedHit>, &'static str) {
        if prefer_blood && self.is_blood_available() && !candidates.is_empty() {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let req = serde_json::json!({
                "cmd": "rerank", "id": id, "query": query, "query_f64": query_f64,
                "query_i8": query_i8, "query_bin": query_bin, "dims": dims,
                "top_k": top_k as u64, "weights": weights, "candidates": candidates,
            });
            if let Ok((resp, _)) = self.rpc(req) {
                if let Some(parsed) = resp.get("hits").and_then(|v| serde_json::from_value(v.clone()).ok()) {
                    if let Ok(mut g) = self.inner.lock() { g.reranks += 1; }
                    return (parsed, "blood");
                }
            }
        }
        if let Ok(mut g) = self.inner.lock() { g.fallback_calls += 1; }
        (rust_rerank(top_k, weights, candidates), "rust")
    }

    pub fn layout(
        &self,
        nodes: &[BloodForceNode],
        links: &[BloodForceLink],
        config: &BloodForceConfig,
        prefer_blood: bool,
    ) -> (BloodLayoutResult, &'static str) {
        if prefer_blood && self.is_blood_available() && !nodes.is_empty() {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let req = serde_json::json!({ "cmd": "layout", "id": id, "nodes": nodes, "links": links, "config": config });
            if let Ok((resp, _)) = self.rpc(req) {
                if let (Some(alpha), Some(iters), Some(conv), Some(ke), Some(out_nodes)) = (
                    resp.get("alpha").and_then(|v| v.as_f64()),
                    resp.get("iterations_run").and_then(|v| v.as_u64()),
                    resp.get("converged").and_then(|v| v.as_bool()),
                    resp.get("kinetic_energy").and_then(|v| v.as_f64()),
                    resp.get("nodes").and_then(|v| serde_json::from_value(v.clone()).ok()),
                ) {
                    if let Ok(mut g) = self.inner.lock() { g.layouts += 1; }
                    return (BloodLayoutResult { alpha, iterations_run: iters, converged: conv, kinetic_energy: ke, nodes: out_nodes }, "blood");
                }
            }
        }
        if let Ok(mut g) = self.inner.lock() { g.fallback_calls += 1; }
        (crate::graph_layout::rust_barnes_hut_layout(nodes, links, config), "rust")
    }

    pub fn status(&self) -> BloodStatusReport {
        let g = self.inner.lock().unwrap();
        let avg_latency_ms = if g.requests > 0 { g.total_latency_ms / (g.requests as f64) } else { 0.0 };
        BloodStatusReport {
            enabled: true,
            active_backend: if self.is_blood_available() { "blood".into() } else { "rust_fallback".into() },
            engine: self.engine_name.clone(),
            engine_version: self.engine_version.clone(),
            protocol: self.protocol.clone(),
            blood_compiler_version: self.blood_compiler_version.clone(),
            accelerator_binary: self.binary_path.as_ref().map(|p| p.to_string_lossy().to_string()),
            accelerator_sha256: self.binary_sha256.clone(),
            self_test_passed: self.self_test_passed,
            fallback_reason: g.fallback_reason.clone(),
            capabilities: vec!["batch_hamming".into(), "batch_cosine_i8".into(), "rerank".into(), "layout".into(), "stats".into()],
            stats: BloodStats {
                requests: g.requests,
                reranks: g.reranks,
                batch_cosine_i8: g.batch_cosine_i8,
                batch_hamming: g.batch_hamming,
                layouts: g.layouts,
                fallback_calls: g.fallback_calls,
                errors: g.errors,
                avg_latency_ms,
                uptime_ms: g.started_at.elapsed().as_millis() as u64,
                last_error: g.last_error.clone(),
            },
        }
    }
}

#[cfg(test)]
mod tests;
