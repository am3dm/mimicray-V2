import { spawn } from 'child_process';

/**
 * child-spawn.js — standalone helper for safe external-process execution.
 *
 * Features
 * ────────────────────────────────────────────────────────────────
 * • `spawn` with `shell: false` — binary argv array only
 * • Wall-clock timeout: SIGTERM → 2 s grace → SIGKILL
 * • Full stdout / stderr capture — nothing reaches the terminal
 * • Buffer limit: 256 KiB per stream (discards further data)
 * • Event-aware: resolves after `close` regardless of timeout
 *
 * @returns {{ stdout: string, stderr: string, timedOut: boolean, exitCode: number }}
 */
export function timeoutBuffer(cmd, { timeoutMs = 30000, bufferLimit = 256 * 1024 } = {}) {
  return new Promise((resolve) => {
    const MAX = bufferLimit;
    let stdout = '';
    let stderr = '';
    let timedOut = false;

    const proc = spawn(cmd[0], cmd.slice(1), {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, PYTHONUNBUFFERED: '1' }
    });

    const kill = () => {
      if (timedOut) return;
      timedOut = true;
      try { proc.kill('SIGTERM'); } catch {}
      const grace = setTimeout(() => {
        try { proc.kill('SIGKILL'); } catch {}
      }, 2000);
      grace.unref();
    };

    const timer = setTimeout(kill, timeoutMs);
    timer.unref();

    const drain = (buf, chunk) => {
      if (buf.length < MAX) {
        buf += chunk;
      } else if (buf.length === MAX) {
        // Log truncation once per stream (would reach logger here; silent for now)
      }
      return buf;
    };

    proc.stdout.on('data', (d) => { stdout = drain(stdout, d.toString()); });
    proc.stderr.on('data', (d) => { stderr = drain(stderr, d.toString()); });

    proc.on('close', (code) => {
      clearTimeout(timer);
      resolve({ stdout: stdout.trim(), stderr: stderr.trim(), exitCode: code ?? -1, timedOut });
    });

    proc.on('error', (err) => {
      clearTimeout(timer);
      resolve({ stdout, stderr: err.message, exitCode: -1, timedOut: false });
    });
  });
}

/** Kill helper for hot-reload or reuse scenarios. */
export function killProcess(proc) {
  if (!proc?.pid) return false;
  try {
    // SIGINT for cooperative shutdown, fall back to SIGTERM
    proc.kill('SIGINT');
    setTimeout(() => {
      try { proc.kill('SIGTERM'); } catch {}
    }, 4000).unref();
    return true;
  } catch {
    return false;
  }
}
