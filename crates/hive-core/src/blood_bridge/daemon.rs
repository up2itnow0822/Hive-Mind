use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde::Deserialize;

use crate::types::{HiveError, HiveResult};

use super::types::BLOOD_MAX_RESPONSE_BYTES;

#[derive(Debug, Deserialize)]
pub(crate) struct HealthOutput {
    pub ok: bool,
    #[serde(default)]
    pub engine: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub blood_version: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub self_test_passed: bool,
}

pub(crate) struct DaemonProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl DaemonProcess {
    pub(crate) fn spawn(bin: &Path) -> HiveResult<Self> {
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

    pub(crate) fn send_line(&mut self, payload: &str) -> HiveResult<String> {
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

    pub(crate) fn shutdown(&mut self) {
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

pub(crate) fn run_health_check(bin: &Path) -> HiveResult<HealthOutput> {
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
    serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim())
        .map_err(|e| HiveError::Storage(format!("invalid --health json: {e}")))
}
