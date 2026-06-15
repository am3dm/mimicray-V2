import { spawn } from 'child_process';
import fs from 'fs';
import ScanDatabase from '../database/index.js';
import logger from '../utils/logger.js';
import BaseAdapter from './base-adapter.js';

/**
 * ZapAdapter — OWASP ZAP via REST API.
 *
 * Lifecycle:
 *  bootstrap()  → checks :8080, starts ZAP daemon (30 s timeout)
 *  _doExecute() → spider + active scan → fetch alerts
 *  teardown()   → kills daemon only if this instance started it
 *
 * Unified output schema (same as every adapter):
 * { target, port, service, success, vulnerabilities: [], sessionId, rawOutput, error, adapter }
 */
class ZapAdapter extends BaseAdapter {
  constructor(options = {}) {
    super('zap');
    this.zapDir = options.zapDir || '/opt/zap';
    this.timeoutMs = options.timeoutMs || 30_000;
    this._db = options.db || null;
    this._scanId = options.scanId || null;
    this._daemonProcess = null;
    this._startedDaemon = false;
  }

  // ─── Daemon lifecycle ───────────────────────────────────────────────────
  async bootstrap() {
    if (await this._isZapUp()) {
      logger.infoColored('ZapAdapter', 'ZAP API already available on :8080');
      return;
    }
    logger.infoColored('ZapAdapter', 'ZAP not on :8080 — starting daemon...');

    const zapInfo = this._findZap();
    let cmd, args;

    if (zapInfo.type === 'jar') {
      cmd = 'java';
      args = [
        '-Xmx512m',
        '-jar', zapInfo.path,
        '-daemon',
        '-host', '127.0.0.1',
        '-port', '8080',
        '-config', 'api.disablekey=true',
        '-config', 'api.addrs.addr.name=.*',
        '-config', 'api.addrs.addr.regex=true'
      ];
    } else {
      cmd = zapInfo.path;
      args = [
        '-daemon',
        '-host', '127.0.0.1',
        '-port', '8080',
        '-config', 'api.disablekey=true',
        '-config', 'api.addrs.addr.name=.*',
        '-config', 'api.addrs.addr.regex=true'
      ];
    }

    this._daemonProcess = spawn(cmd, args, {
      stdio: 'pipe',
      env: { ...process.env, HOME: this.zapDir },
      detached: true
    });
    this._startedDaemon = true;
    this._daemonProcess.unref();

    // Prevent unhandled error events from crashing the process
    this._daemonProcess.on('error', (err) => {
      logger.warning(`[ZapAdapter] Failed to start daemon: ${err.message}`);
    });

    const ready = await this._waitForPort(8080, 30_000);
    if (!ready) {
      throw new Error('ZAP daemon failed to start within 30 seconds. Install zap.sh and ensure Java (JRE) is available.');
    }
    logger.successColored('ZapAdapter', 'ZAP daemon started on :8080');
  }

  async teardown() {
    if (this._startedDaemon && this._daemonProcess?.pid) {
      logger.infoColored('ZapAdapter', 'Stopping ZAP daemon...');
      try { this._daemonProcess.kill('SIGTERM'); } catch {}
      await new Promise(r => setTimeout(r, 3000));
      try { this._daemonProcess.kill('SIGKILL'); } catch {}
      this._daemonProcess = null;
      this._startedDaemon = false;
    }
  }

  // ─── Execute ────────────────────────────────────────────────────────────
  async _doExecute({ target, port, service, options = {} }) {
    const openPorts = options.openPorts || [];
    const hasHttp = openPorts.some(p =>
      p.port > 0 && (p.service || '').toLowerCase().match(/http|https|web|www/)
    );
    if (openPorts.length > 0 && !hasHttp) {
      logger.warningColored('ZapAdapter', `${target} — no HTTP/HTTPS services discovered. Skipping.`);
      return this._makeResult({ target, port, service: 'http', success: false, error: 'No HTTP/HTTPS services discovered' });
    }

    const effectivePort = port > 0 ? port : 80;
    const baseUrl = `http${effectivePort === 443 ? 's' : ''}://${target}:${effectivePort}`;

    try {
      await this._zapCall('spider/scan', { url: baseUrl, maxChildren: 10 });
      await this._pollScan('spider', baseUrl);

      await this._zapCall('ascan/scan', { url: baseUrl, recurse: true });
      await this._pollScan('ascan', baseUrl);

      const alertsJson = await this._zapCall('core/alerts', { baseurl: baseUrl });
      const vulns = this._parseAlerts(alertsJson);
      this._persist(target, port, service ?? 'http', vulns);

      return this._makeResult({
        target, port, service: service ?? 'http',
        success: vulns.length > 0,
        vulnerabilities: vulns,
        rawOutput: JSON.stringify(alertsJson)
      });

    } catch (err) {
      logger.alertColored('ZapAdapter', `${target}:${effectivePort} — ${err.message}`);
      return this._makeResult({ target, port: effectivePort, service, error: err.message });
    } finally {
      await this.teardown();
    }
  }

  // ─── HTTP helpers ───────────────────────────────────────────────────────
  async _zapCall(endpoint, params = {}) {
    const url = `http://127.0.0.1:8080/JSON/${endpoint}/?${new URLSearchParams(params).toString()}`;
    const res = await fetch(url);
    if (!res.ok) throw new Error(`ZAP API ${endpoint} → HTTP ${res.status}`);
    return res.json();
  }

  async _pollScan(scanType, baseUrl) {
    const deadline = Date.now() + 60_000;
    while (Date.now() < deadline) {
      const data   = await this._zapCall(`${scanType}/status`, { scanId: '' });
      const status = data[`${scanType}Progress`] ?? '100';
      if (parseInt(status, 10) >= 100) {
        logger.successColored('ZapAdapter', `${scanType} scan complete`);
        return;
      }
      await new Promise(r => setTimeout(r, 3000));
    }
    throw new Error(`${scanType} timed out after 60 s`);
  }

  async _isZapUp() {
    try {
      const res = await fetch('http://127.0.0.1:8080/JSON/core/view/version/');
      return res.ok;
    } catch { return false; }
  }

  async _waitForPort(port, timeoutMs) {
    const net  = await import('net');
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      try {
        await new Promise((resolve, reject) => {
          const s = net.default.createConnection(port, '127.0.0.1');
          s.on('connect', () => { s.destroy(); resolve(true); });
          s.on('error', reject);
        });
        return true;
      } catch { await new Promise(r => setTimeout(r, 1000)); }
    }
    return false;
  }

  // ─── Parsers / persistence ─────────────────────────────────────────────
  _parseAlerts(data) {
    const alerts = Array.isArray(data?.alerts) ? data.alerts : (data?.alerts || []);
    return alerts.map(a => ({
      id:     a.alertRef || `zap-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      name:   a.alert     || 'ZAP finding',
      severity: (a.risk  || 'info').toLowerCase(),
      port:   parseInt(a.port || 0, 10),
      service: 'http',
      description: a.description || null
    }));
  }

  _persist(target, port, service, vulns) {
    if (!this._db || !this._scanId) return;
    try {
      for (const v of vulns) {
        this._db.addResultWithVulnerability(this._scanId, {
          port, status: 'open', service, vulnerability: v.name,
          cve_id: null, exploit_url: null, confidence: 0.6
        });
      }
    } catch (dbErr) {
      if (dbErr instanceof Error) logger.warningColored('ZapAdapter', `DB write failed: ${dbErr.message}`);
    }
  }

  _findZap() {
    const jarCandidates = [
      '/usr/share/zaproxy/zap-2.17.0.jar',
      '/usr/share/zaproxy/zap.jar',
      '/opt/zap/zap.jar',
      '/zap/zap.jar'
    ];
    for (const jar of jarCandidates) {
      if (fs.existsSync(jar)) return { type: 'jar', path: jar };
    }

    const shellCandidates = ['zap.sh', 'zaproxy', '/usr/bin/zaproxy', '/usr/local/bin/zap.sh'];
    for (const c of shellCandidates) {
      try {
        const { execSync } = require('child_process');
        execSync(`which "${c}" 2>/dev/null`, { stdio: 'ignore' });
        return { type: 'shell', path: c };
      } catch {}
    }
    return { type: 'shell', path: 'zaproxy' };
  }
}

ZapAdapter.validateOutput = (result) => {
  const missing = ['target', 'adapter'].filter(f => result[f] == null);
  if (missing.length) throw new TypeError(`ZapAdapter missing fields: ${missing.join(', ')}`);
};

export default ZapAdapter;