import { spawn } from 'child_process';
import { killProcess } from '../utils/child-spawn.js';
import ScanDatabase from '../database/index.js';
import logger from '../utils/logger.js';
import BaseAdapter from './base-adapter.js';

/**
 * SQLmapAdapter — SQL injection detection via sqlmapapi REST API.
 *
 * Lifecycle:
 *  bootstrap() → starts sqlmapapi.py on 127.0.0.1:8775 (30 s timeout)
 *  execute()  → POST /task/new → POST /scan/<id>/start → poll → GET /scan/<id>/data
 *  teardown() → kills sqlmapapi if this instance started it
 */
class SQLmapAdapter extends BaseAdapter {
  constructor(options = {}) {
    super('sqlmap');
    this.sqlmapDir = options.sqlmapDir || '/usr/share/sqlmap';
    this.timeoutMs = options.timeoutMs || 30_000;
    this._db = options.db || null;
    this._scanId = options.scanId || null;
    this._daemonProcess = null;
    this._startedDaemon = false;
  }

  async bootstrap() {
    try {
      const res = await fetch('http://127.0.0.1:8775/task/new');
      if (res.ok) {
        logger.infoColored('SQLmapAdapter', 'sqlmapapi already running on :8775');
        return;
      }
    } catch {}

    logger.infoColored('SQLmapAdapter', 'sqlmapapi not found — starting daemon...');
    this._daemonProcess = spawn('python3', ['sqlmapapi.py', '-s', '-H', '127.0.0.1', '-p', '8775'], {
      cwd: this.sqlmapDir, stdio: 'pipe', shell: false,
      env: { ...process.env, PYTHONUNBUFFERED: '1' }
    });
    this._startedDaemon = true;

    // Prevent unhandled error events from crashing the process
    this._daemonProcess.on('error', (err) => {
      logger.warning(`[SQLmapAdapter] Failed to start daemon: ${err.message}`);
    });

    const ready = await this._waitForPort(8775, 30_000);
    if (!ready) {
      throw new Error('sqlmapapi failed to start within 30 s. Install sqlmap and ensure sqlmapapi.py is accessible.');
    }
    logger.successColored('SQLmapAdapter', 'sqlmapapi running on :8775');
  }

  async teardown() {
    if (this._startedDaemon && this._daemonProcess?.pid) {
      logger.infoColored('SQLmapAdapter', 'Stopping sqlmapapi...');
      try { this._daemonProcess.kill('SIGTERM'); } catch {}
      await new Promise(r => setTimeout(r, 3000));
      try { this._daemonProcess.kill('SIGKILL'); } catch {}
      this._daemonProcess = null;
      this._startedDaemon = false;
    }
  }

  async _doExecute({ target, port, service, options = {} }) {
    // Skip if no HTTP/HTTPS ports discovered by Nmap
    const openPorts = options.openPorts || [];
    const hasHttp = openPorts.some(p =>
      p.port > 0 && (p.service || '').toLowerCase().match(/http|https|web|www/)
    );
    if (openPorts.length > 0 && !hasHttp) {
      logger.warningColored('SQLmap', `${target} — no HTTP/HTTPS services discovered. Skipping.`);
      return this._makeResult({ target, port, service: 'http', success: false, error: 'No HTTP/HTTPS services discovered' });
    }

    const effectivePort = port > 0 ? port : 80;
    const url = options.url || `http${effectivePort === 443 ? 's' : ''}://${target}:${effectivePort}`;
    try {
      // bootstrap() is called by BaseAdapter.execute() before _doExecute()

      // Create scan task
      const taskRes = await fetch('http://127.0.0.1:8775/task/new');
      const taskJson = await taskRes.json();
      const taskId = taskJson.taskid;
      if (!taskId) throw new Error('sqlmapapi: no taskid returned');

      // Start scan
      const startRes = await fetch(`http://127.0.0.1:8775/scan/${taskId}/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, level: options.level || 1, risk: options.risk || 1, batch: true })
      });
      if (!startRes.ok) throw new Error(`sqlmapapi scan start failed: ${startRes.status}`);

      // Poll until complete
      await this._pollTask(taskId, options.timeoutMs || 120_000);

      // Get data
      const dataRes = await fetch(`http://127.0.0.1:8775/scan/${taskId}/data`);
      const dataJson = await dataRes.json();

      const vulns = this._parseData(dataJson, url);
      this._persist(target, port, service, vulns);

      return this._makeResult({
        target, port, service: service || 'http',
        success: vulns.length > 0,
        vulnerabilities: vulns,
        rawOutput: JSON.stringify(dataJson)
      });

    } catch (err) {
      logger.alertColored('SQLmapAdapter', `${target}:${port} — ${err.message}`);
      return this._makeResult({ target, port, service, error: err.message });
    } finally {
      await this.teardown();
    }
  }

  async _pollTask(taskId, deadlineMs) {
    const deadline = Date.now() + deadlineMs;
    let lastStatus = 'not started';
    while (Date.now() < deadline) {
      try {
        const res = await fetch(`http://127.0.0.1:8775/scan/${taskId}/status`);
        const json = await res.json();
        const status = (json.status || '').toLowerCase();
        lastStatus = status;

        if (status === 'terminated' || status === 'aborted') return;
        if (status === 'running') { await new Promise(r => setTimeout(r, 3000)); continue; }
        // Handle 'idle' or 'waiting' - scan might be queued
        await new Promise(r => setTimeout(r, 2000));
      } catch (e) {
        logger.warningColored('SQLmapAdapter', `Poll error: ${e.message}`);
        await new Promise(r => setTimeout(r, 3000));
      }
    }
    if (lastStatus !== 'terminated') {
      logger.warningColored('SQLmapAdapter', `Scan timeout, last status: ${lastStatus}`);
    }
  }

  _parseData(data, url) {
    const vulns = [];
    if (!data?.data) return vulns;
    for (const item of data.data) {
      for (const [db, tables] of Object.entries(item ?? {})) {
        if (typeof tables === 'object' && tables !== null) {
          vulns.push({
            id: `sqlmap-${Date.now()}-${Math.random().toString(36).slice(2)}`,
            name: `Database: ${db}`,
            severity: 'critical',
            matched_url: url,
            port: null
          });
        }
      }
    }
    return vulns;
  }

  _persist(target, port, service, vulns) {
    if (!this._db || !this._scanId) return;
    try {
      for (const v of vulns) {
        this._db.addResultWithVulnerability(this._scanId, {
          port, status: 'open', service, vulnerability: v.name,
          cve_id: null, exploit_url: null, confidence: 0.9
        });
      }
    } catch (dbErr) {
      if (dbErr instanceof Error) logger.warningColored('SQLmapAdapter', `DB write failed: ${dbErr.message}`);
    }
  }
}

SQLmapAdapter.validateOutput = (result) => {
  const missing = ['target', 'adapter'].filter(f => result[f] == null);
  if (missing.length) throw new TypeError(`SQLmapAdapter missing fields: ${missing.join(', ')}`);
};

export default SQLmapAdapter;
