use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::types::{HiveError, HiveResult};

pub const BLOOD_PROTOCOL: &str = "ndjson-v1";
pub const BLOOD_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub const BLOOD_RPC_TIMEOUT_MS: u64 = 5_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodHammingMatch {
    pub index: u64,
    pub distance: u64,
    pub similarity: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodRerankWeights {
    pub w_vector: f64,
    pub w_bm25: f64,
    pub w_rrf: f64,
    pub w_pheromone: f64,
    pub w_tier: f64,
    pub w_recency: f64,
    pub w_graph: f64,
    pub rrf_k: f64,
    pub recency_half_life_secs: f64,
    pub binary_prefilter_k: u64,
}

impl Default for BloodRerankWeights {
    fn default() -> Self {
        Self {
            w_vector: 0.35,
            w_bm25: 0.25,
            w_rrf: 0.20,
            w_pheromone: 0.08,
            w_tier: 0.04,
            w_recency: 0.04,
            w_graph: 0.04,
            rrf_k: 60.0,
            recency_half_life_secs: 86_400.0,
            binary_prefilter_k: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodRerankCandidate {
    pub id: String,
    pub text: String,
    pub bm25_score: f64,
    pub vector_score: f64,
    pub vec_f64: Vec<f64>,
    pub vec_i8: Vec<i8>,
    pub vec_bin: Vec<u64>,
    pub pheromone: f64,
    pub tier: String,
    pub age_secs: f64,
    pub graph_hops: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodRankedHit {
    pub id: String,
    pub score: f64,
    pub vector_score: f64,
    pub bm25_score: f64,
    pub rrf_score: f64,
    pub pheromone_boost: f64,
    pub tier_boost: f64,
    pub recency_score: f64,
    pub graph_bonus: f64,
    pub rank: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodForceNode {
    pub x: f64,
    pub y: f64,
    pub vx: f64,
    pub vy: f64,
    #[serde(default)]
    pub fx: Option<f64>,
    #[serde(default)]
    pub fy: Option<f64>,
    pub radius: f64,
    pub charge: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodForceLink {
    pub source: u64,
    pub target: u64,
    pub distance: f64,
    pub strength: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodForceConfig {
    pub iterations: u64,
    pub alpha: f64,
    pub alpha_min: f64,
    pub alpha_decay: f64,
    pub alpha_target: f64,
    pub velocity_decay: f64,
    pub theta: f64,
    pub distance_min: f64,
    pub distance_max: f64,
    pub center_x: f64,
    pub center_y: f64,
    pub center_strength: f64,
    pub collide_strength: f64,
    pub collide_iterations: u64,
    pub enable_collide: bool,
    pub enable_center: bool,
}

impl Default for BloodForceConfig {
    fn default() -> Self {
        Self {
            iterations: 120,
            alpha: 1.0,
            alpha_min: 0.001,
            alpha_decay: 0.0228,
            alpha_target: 0.0,
            velocity_decay: 0.4,
            theta: 0.9,
            distance_min: 1.0,
            distance_max: 1_000_000.0,
            center_x: 0.0,
            center_y: 0.0,
            center_strength: 0.05,
            collide_strength: 0.7,
            collide_iterations: 1,
            enable_collide: true,
            enable_center: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodLayoutResult {
    pub alpha: f64,
    pub iterations_run: u64,
    pub converged: bool,
    pub kinetic_energy: f64,
    pub nodes: Vec<BloodForceNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BloodStats {
    pub requests: u64,
    pub reranks: u64,
    pub batch_cosine_i8: u64,
    pub batch_hamming: u64,
    pub layouts: u64,
    pub fallback_calls: u64,
    pub errors: u64,
    pub avg_latency_ms: f64,
    pub uptime_ms: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodStatusReport {
    pub enabled: bool,
    pub active_backend: String,
    pub engine: String,
    pub engine_version: String,
    pub protocol: String,
    pub blood_compiler_version: String,
    pub accelerator_binary: Option<String>,
    pub accelerator_sha256: Option<String>,
    pub self_test_passed: bool,
    pub fallback_reason: Option<String>,
    pub capabilities: Vec<String>,
    pub stats: BloodStats,
}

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
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        })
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
                "blood daemon response exceeded {} bytes",
                BLOOD_MAX_RESPONSE_BYTES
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

/// Persistent supervised NDJSON client for the native Blood accelerator (`hive-blood-engine`)
/// with automatic crash restart and deterministic Rust fallback.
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

impl BloodBridge {
    /// Auto-discovers `hive-blood-engine` (explicit path -> `HIVE_BLOOD_BIN` -> sibling binary
    /// -> workspace `blood/hive-blood-engine/target/hive-blood-engine` -> `PATH`) and runs `--health`.
    pub fn discover(explicit_bin: Option<&Path>) -> Self {
        let discovered = discover_blood_binary(explicit_bin);
        let mut engine_name = "hive-blood-engine".to_string();
        let mut engine_version = "0.1.0".to_string();
        let mut blood_compiler_version = "blood 0.0.26".to_string();
        let mut protocol = BLOOD_PROTOCOL.to_string();
        let mut self_test_passed = false;
        let mut binary_sha256 = None;
        let mut fallback_reason: Option<String> = None;
        let mut verified_path: Option<PathBuf> = None;

        if let Some(path) = discovered {
            binary_sha256 = compute_file_sha256(&path);
            match run_health_check(&path) {
                Ok(health) if health.ok && health.self_test_passed => {
                    if !health.engine.is_empty() {
                        engine_name = health.engine;
                    }
                    if !health.version.is_empty() {
                        engine_version = health.version;
                    }
                    if !health.blood_version.is_empty() {
                        blood_compiler_version = format!("blood {}", health.blood_version);
                    }
                    if !health.protocol.is_empty() {
                        protocol = health.protocol;
                    }
                    self_test_passed = true;
                    verified_path = Some(path);
                }
                Ok(health) => {
                    fallback_reason = Some(format!(
                        "blood binary health check failed (ok={}, self_test_passed={})",
                        health.ok, health.self_test_passed
                    ));
                }
                Err(e) => {
                    fallback_reason = Some(format!("blood binary --health failed: {e}"));
                }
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
            inner: Mutex::new(BridgeInner {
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
            }),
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
            inner: Mutex::new(BridgeInner {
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
                fallback_reason: Some(reason.into()),
            }),
        }
    }

    pub fn is_blood_available(&self) -> bool {
        self.binary_path.is_some() && self.self_test_passed
    }

    pub fn binary_path(&self) -> Option<&Path> {
        self.binary_path.as_deref()
    }

    fn rpc(&self, req_val: serde_json::Value) -> HiveResult<(serde_json::Value, f64)> {
        let Some(bin) = self.binary_path.as_deref() else {
            return Err(HiveError::Storage("blood binary unavailable".into()));
        };
        let payload = serde_json::to_string(&req_val)?;
        let start = Instant::now();

        let mut guard = self
            .inner
            .lock()
            .map_err(|e| HiveError::Storage(format!("blood bridge mutex poisoned: {e}")))?;

        let mut last_err = None;
        for attempt in 0..2 {
            if guard.daemon.is_none() {
                match DaemonProcess::spawn(bin) {
                    Ok(proc) => guard.daemon = Some(proc),
                    Err(e) => {
                        last_err = Some(e);
                        break;
                    }
                }
            }
            if let Some(proc) = guard.daemon.as_mut() {
                match proc.send_line(&payload) {
                    Ok(resp_line) => {
                        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                        if elapsed_ms > BLOOD_RPC_TIMEOUT_MS as f64 {
                            guard.daemon = None;
                            last_err = Some(HiveError::Storage(format!(
                                "blood RPC exceeded {}ms timeout ({elapsed_ms:.2}ms)",
                                BLOOD_RPC_TIMEOUT_MS
                            )));
                            break;
                        }
                        let parsed: serde_json::Value = serde_json::from_str(resp_line.trim())
                            .map_err(|e| {
                                HiveError::Storage(format!("invalid blood JSON response: {e}"))
                            })?;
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
                        return Ok((parsed, elapsed_ms));
                    }
                    Err(e) => {
                        // Daemon crashed or pipe closed — drop and retry once cleanly.
                        guard.daemon = None;
                        last_err = Some(e);
                        if attempt == 1 {
                            break;
                        }
                    }
                }
            }
        }

        let err = last_err.unwrap_or_else(|| HiveError::Storage("blood rpc failed".into()));
        guard.errors += 1;
        guard.last_error = Some(err.to_string());
        Err(err)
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

    /// Executes binary Hamming batch search via Blood (or deterministic Rust fallback).
    /// Returns `(matches, engine_label)`.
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
                "cmd": "batch_hamming",
                "id": id,
                "dims": dims,
                "query": query,
                "docs": docs,
                "top_k": top_k as u64,
            });
            if let Ok((resp, _)) = self.rpc(req) {
                if let Some(arr) = resp.get("results") {
                    if let Ok(parsed) = serde_json::from_value::<Vec<BloodHammingMatch>>(arr.clone())
                    {
                        if let Ok(mut g) = self.inner.lock() {
                            g.batch_hamming += 1;
                        }
                        return (parsed, "blood");
                    }
                }
            }
        }
        if let Ok(mut g) = self.inner.lock() {
            g.fallback_calls += 1;
        }
        (rust_batch_hamming(dims, query, docs, top_k), "rust")
    }

    /// Executes int8 cosine batch scoring via Blood (or deterministic Rust fallback).
    /// Returns `(scores, engine_label)`.
    pub fn batch_cosine_i8(
        &self,
        query: &[i8],
        docs: &[Vec<i8>],
        prefer_blood: bool,
    ) -> (Vec<f64>, &'static str) {
        if prefer_blood && self.is_blood_available() && !docs.is_empty() {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let req = serde_json::json!({
                "cmd": "batch_cosine_i8",
                "id": id,
                "query": query,
                "docs": docs,
            });
            if let Ok((resp, _)) = self.rpc(req) {
                if let Some(arr) = resp.get("scores") {
                    if let Ok(parsed) = serde_json::from_value::<Vec<f64>>(arr.clone()) {
                        if let Ok(mut g) = self.inner.lock() {
                            g.batch_cosine_i8 += 1;
                        }
                        return (parsed, "blood");
                    }
                }
            }
        }
        if let Ok(mut g) = self.inner.lock() {
            g.fallback_calls += 1;
        }
        (rust_batch_cosine_i8(query, docs), "rust")
    }

    /// Executes hybrid multi-signal rerank via Blood (or deterministic Rust fallback).
    /// Returns `(hits, engine_label)`.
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
                "cmd": "rerank",
                "id": id,
                "query": query,
                "query_f64": query_f64,
                "query_i8": query_i8,
                "query_bin": query_bin,
                "dims": dims,
                "top_k": top_k as u64,
                "weights": weights,
                "candidates": candidates,
            });
            if let Ok((resp, _)) = self.rpc(req) {
                if let Some(arr) = resp.get("hits") {
                    if let Ok(parsed) = serde_json::from_value::<Vec<BloodRankedHit>>(arr.clone()) {
                        if let Ok(mut g) = self.inner.lock() {
                            g.reranks += 1;
                        }
                        return (parsed, "blood");
                    }
                }
            }
        }
        if let Ok(mut g) = self.inner.lock() {
            g.fallback_calls += 1;
        }
        (rust_rerank(top_k, weights, candidates), "rust")
    }

    /// Executes Barnes-Hut force-directed layout via Blood (or deterministic Rust fallback).
    /// Returns `(layout_result, engine_label)`.
    pub fn layout(
        &self,
        nodes: &[BloodForceNode],
        links: &[BloodForceLink],
        config: &BloodForceConfig,
        prefer_blood: bool,
    ) -> (BloodLayoutResult, &'static str) {
        if prefer_blood && self.is_blood_available() && !nodes.is_empty() {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let req = serde_json::json!({
                "cmd": "layout",
                "id": id,
                "nodes": nodes,
                "links": links,
                "config": config,
            });
            if let Ok((resp, _)) = self.rpc(req) {
                if let (Some(alpha), Some(iters), Some(conv), Some(ke), Some(out_nodes)) = (
                    resp.get("alpha").and_then(|v| v.as_f64()),
                    resp.get("iterations_run").and_then(|v| v.as_u64()),
                    resp.get("converged").and_then(|v| v.as_bool()),
                    resp.get("kinetic_energy").and_then(|v| v.as_f64()),
                    resp.get("nodes")
                        .and_then(|v| serde_json::from_value::<Vec<BloodForceNode>>(v.clone()).ok()),
                ) {
                    if let Ok(mut g) = self.inner.lock() {
                        g.layouts += 1;
                    }
                    return (
                        BloodLayoutResult {
                            alpha,
                            iterations_run: iters,
                            converged: conv,
                            kinetic_energy: ke,
                            nodes: out_nodes,
                        },
                        "blood",
                    );
                }
            }
        }
        if let Ok(mut g) = self.inner.lock() {
            g.fallback_calls += 1;
        }
        (
            crate::graph_layout::rust_barnes_hut_layout(nodes, links, config),
            "rust",
        )
    }

    pub fn status(&self) -> BloodStatusReport {
        let g = self.inner.lock().unwrap();
        let avg_latency_ms = if g.requests > 0 {
            g.total_latency_ms / (g.requests as f64)
        } else {
            0.0
        };
        let active_backend = if self.is_blood_available() {
            "blood".to_string()
        } else {
            "rust_fallback".to_string()
        };
        BloodStatusReport {
            enabled: true,
            active_backend,
            engine: self.engine_name.clone(),
            engine_version: self.engine_version.clone(),
            protocol: self.protocol.clone(),
            blood_compiler_version: self.blood_compiler_version.clone(),
            accelerator_binary: self
                .binary_path
                .as_ref()
                .map(|p| p.to_string_lossy().to_string()),
            accelerator_sha256: self.binary_sha256.clone(),
            self_test_passed: self.self_test_passed,
            fallback_reason: g.fallback_reason.clone(),
            capabilities: vec![
                "batch_hamming".into(),
                "batch_cosine_i8".into(),
                "rerank".into(),
                "layout".into(),
                "stats".into(),
            ],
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

fn is_executable_regular_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn discover_blood_binary(explicit: Option<&Path>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = explicit {
        candidates.push(p.to_path_buf());
    }
    if let Ok(env_p) = std::env::var("HIVE_BLOOD_BIN") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("hive-blood-engine"));
            for anc in dir.ancestors().take(5) {
                candidates.push(anc.join("blood/hive-blood-engine/target/hive-blood-engine"));
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        for anc in cwd.ancestors().take(5) {
            candidates.push(anc.join("blood/hive-blood-engine/target/hive-blood-engine"));
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            candidates.push(dir.join("hive-blood-engine"));
        }
    }

    for cand in candidates {
        if is_executable_regular_file(&cand) {
            return Some(cand.canonicalize().unwrap_or(cand));
        }
    }
    None
}

fn compute_file_sha256(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let mut h = Sha256::new();
    h.update(&bytes);
    Some(hex::encode(h.finalize()))
}

fn run_health_check(bin: &Path) -> HiveResult<HealthOutput> {
    let out = Command::new(bin)
        .arg("--health")
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| HiveError::Storage(format!("spawn --health failed: {e}")))?;
    if !out.status.success() {
        return Err(HiveError::Storage(format!(
            "--health exited with status {}",
            out.status
        )));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(stdout.trim())
        .map_err(|e| HiveError::Storage(format!("invalid --health json: {e}")))
}

pub fn rust_batch_hamming(
    dims: u64,
    query: &[u64],
    docs: &[Vec<u64>],
    top_k: usize,
) -> Vec<BloodHammingMatch> {
    let denom = dims.max(1) as f64;
    let mut out: Vec<BloodHammingMatch> = docs
        .iter()
        .enumerate()
        .map(|(idx, doc)| {
            let mut dist = 0u64;
            let n = query.len().min(doc.len());
            for i in 0..n {
                dist += (query[i] ^ doc[i]).count_ones() as u64;
            }
            let sim = (1.0 - (dist as f64) / denom).clamp(0.0, 1.0);
            BloodHammingMatch {
                index: idx as u64,
                distance: dist,
                similarity: sim,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        a.distance
            .cmp(&b.distance)
            .then_with(|| a.index.cmp(&b.index))
    });
    if top_k > 0 && out.len() > top_k {
        out.truncate(top_k);
    }
    out
}

pub fn rust_batch_cosine_i8(query: &[i8], docs: &[Vec<i8>]) -> Vec<f64> {
    let q_norm: f64 = query
        .iter()
        .map(|&v| (v as f64) * (v as f64))
        .sum::<f64>()
        .sqrt();
    if q_norm <= 1e-12 {
        return vec![0.0; docs.len()];
    }
    docs.iter()
        .map(|doc| {
            let len = query.len().min(doc.len());
            let mut dot = 0i64;
            let mut d_norm_sq = 0i64;
            for i in 0..len {
                let q = query[i] as i64;
                let d = doc[i] as i64;
                dot += q * d;
                d_norm_sq += d * d;
            }
            let d_norm = (d_norm_sq as f64).sqrt();
            if d_norm <= 1e-12 {
                0.0
            } else {
                ((dot as f64) / (q_norm * d_norm)).clamp(-1.0, 1.0)
            }
        })
        .collect()
}

pub fn rust_rerank(
    top_k: usize,
    weights: &BloodRerankWeights,
    candidates: &[BloodRerankCandidate],
) -> Vec<BloodRankedHit> {
    if candidates.is_empty() {
        return Vec::new();
    }
    let n = candidates.len();
    let max_bm25 = candidates
        .iter()
        .map(|c| c.bm25_score.max(0.0))
        .fold(0.0_f64, f64::max)
        .max(1e-9);

    let mut vec_order: Vec<usize> = (0..n).collect();
    vec_order.sort_by(|&a, &b| {
        candidates[b]
            .vector_score
            .total_cmp(&candidates[a].vector_score)
            .then_with(|| a.cmp(&b))
    });
    let mut vec_rank = vec![n; n];
    for (pos, &idx) in vec_order.iter().enumerate() {
        vec_rank[idx] = pos + 1;
    }

    let mut bm_order: Vec<usize> = (0..n).collect();
    bm_order.sort_by(|&a, &b| {
        candidates[b]
            .bm25_score
            .total_cmp(&candidates[a].bm25_score)
            .then_with(|| a.cmp(&b))
    });
    let mut bm_rank = vec![n; n];
    for (pos, &idx) in bm_order.iter().enumerate() {
        bm_rank[idx] = pos + 1;
    }

    let rrf_k = weights.rrf_k.max(1.0);
    let max_rrf = 2.0 / (rrf_k + 1.0);

    let mut hits: Vec<BloodRankedHit> = candidates
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let v_norm = ((c.vector_score + 1.0) * 0.5).clamp(0.0, 1.0);
            let b_norm = (c.bm25_score.max(0.0) / max_bm25).clamp(0.0, 1.0);
            let rrf_raw = 1.0 / (rrf_k + vec_rank[i] as f64) + 1.0 / (rrf_k + bm_rank[i] as f64);
            let rrf_norm = (rrf_raw / max_rrf).clamp(0.0, 1.0);
            let pher = if c.pheromone > 0.0 {
                1.0 - (-c.pheromone).exp()
            } else {
                0.0
            };
            let tier_b = match c.tier.as_str() {
                "core" | "perm" => 1.0,
                "procedural" | "long" => 0.90,
                "semantic" | "medium" => 0.85,
                "working" | "short" => 0.70,
                "episodic" | "temp" => 0.55,
                "archival" | "archived" => 0.35,
                _ => 0.50,
            };
            let hl = weights.recency_half_life_secs.max(1.0);
            let rec = if c.age_secs <= 0.0 {
                1.0
            } else {
                (-std::f64::consts::LN_2 * (c.age_secs / hl)).exp()
            };
            let graph_b = if c.graph_hops < 0 {
                0.0
            } else {
                1.0 / (1.0 + c.graph_hops as f64)
            };
            let score = weights.w_vector * v_norm
                + weights.w_bm25 * b_norm
                + weights.w_rrf * rrf_norm
                + weights.w_pheromone * pher
                + weights.w_tier * tier_b
                + weights.w_recency * rec
                + weights.w_graph * graph_b;
            BloodRankedHit {
                id: c.id.clone(),
                score,
                vector_score: c.vector_score,
                bm25_score: c.bm25_score,
                rrf_score: rrf_norm,
                pheromone_boost: pher,
                tier_boost: tier_b,
                recency_score: rec,
                graph_bonus: graph_b,
                rank: 0,
            }
        })
        .collect();

    hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.id.cmp(&b.id))
    });
    if top_k > 0 && hits.len() > top_k {
        hits.truncate(top_k);
    }
    for (idx, h) in hits.iter_mut().enumerate() {
        h.rank = (idx + 1) as u64;
    }
    hits
}

pub fn quantize_binary_words(vec: &[f32]) -> Vec<u64> {
    let n_words = vec.len().div_ceil(64);
    let mut words = vec![0u64; n_words];
    for (i, &v) in vec.iter().enumerate() {
        if v >= 0.0 {
            words[i / 64] |= 1u64 << (i % 64);
        }
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn talks_to_real_blood_binary_when_present_and_falls_back_cleanly() {
        let bridge = BloodBridge::discover(None);
        let status = bridge.status();
        assert_eq!(status.protocol, "ndjson-v1");

        if bridge.is_blood_available() {
            assert!(bridge.ping().unwrap());
            let (scores, eng) = bridge.batch_cosine_i8(
                &[127, 0, -127, 64],
                &[vec![127, 0, -127, 64], vec![-127, 0, 127, -64]],
                true,
            );
            assert_eq!(eng, "blood");
            assert_eq!(scores.len(), 2);
            assert!(scores[0] > 0.99);
            assert!(scores[1] < -0.99);

            let (h_matches, h_eng) = bridge.batch_hamming(
                64,
                &[0xFFFF_FFFF_0000_0000],
                &[vec![0xFFFF_FFFF_0000_0000], vec![0x0000_0000_FFFF_FFFF]],
                2,
                true,
            );
            assert_eq!(h_eng, "blood");
            assert_eq!(h_matches[0].index, 0);
            assert_eq!(h_matches[0].distance, 0);

            let cands = vec![
                BloodRerankCandidate {
                    id: "m1".into(),
                    text: "barnes hut quadtree force layout".into(),
                    bm25_score: 0.0,
                    vector_score: 0.92,
                    vec_f64: vec![],
                    vec_i8: vec![],
                    vec_bin: vec![],
                    pheromone: 1.5,
                    tier: "core".into(),
                    age_secs: 60.0,
                    graph_hops: 0,
                },
                BloodRerankCandidate {
                    id: "m2".into(),
                    text: "unrelated recipe pasta".into(),
                    bm25_score: 0.0,
                    vector_score: 0.10,
                    vec_f64: vec![],
                    vec_i8: vec![],
                    vec_bin: vec![],
                    pheromone: 0.0,
                    tier: "working".into(),
                    age_secs: 500_000.0,
                    graph_hops: 3,
                },
            ];
            let (hits, r_eng) = bridge.rerank(
                "barnes hut quadtree",
                &[],
                &[],
                &[],
                0,
                2,
                &BloodRerankWeights::default(),
                &cands,
                true,
            );
            assert_eq!(r_eng, "blood");
            assert_eq!(hits[0].id, "m1");

            let nodes = vec![
                BloodForceNode {
                    x: 0.0,
                    y: 0.0,
                    vx: 0.0,
                    vy: 0.0,
                    fx: Some(0.0),
                    fy: Some(0.0),
                    radius: 8.0,
                    charge: -30.0,
                },
                BloodForceNode {
                    x: 10.0,
                    y: 0.0,
                    vx: 0.0,
                    vy: 0.0,
                    fx: None,
                    fy: None,
                    radius: 8.0,
                    charge: -30.0,
                },
            ];
            let links = vec![BloodForceLink {
                source: 0,
                target: 1,
                distance: 40.0,
                strength: 0.5,
            }];
            let mut cfg = BloodForceConfig::default();
            cfg.iterations = 25;
            let (layout_res, l_eng) = bridge.layout(&nodes, &links, &cfg, true);
            assert_eq!(l_eng, "blood");
            assert_eq!(layout_res.nodes.len(), 2);
            assert_eq!(layout_res.nodes[0].x, 0.0);
            assert_eq!(layout_res.nodes[0].y, 0.0);
            assert!(layout_res.nodes[1].x > 10.0);
            assert!(bridge.daemon_stats().is_ok());
            bridge.quit();
        }

        // Fallback mode must always succeed deterministically.
        let fb = BloodBridge::rust_only("unit-test");
        assert!(!fb.is_blood_available());
        let (scores, eng) = fb.batch_cosine_i8(&[100, 0], &[vec![100, 0]], true);
        assert_eq!(eng, "rust");
        assert!((scores[0] - 1.0).abs() < 1e-6);
    }
}
