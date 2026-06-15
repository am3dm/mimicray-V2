import { spawn } from 'child_process';
import fs from 'fs';
import ScanDatabase from '../database/index.js';
import logger from '../utils/logger.js';
import BaseAdapter from './base-adapter.js';

/**
 * NucleiAdapter — wraps the `nuclei` CLI tool (ProjectDiscovery) via child
 * process spawning.
 *
 * Must be called with `shell: false`; stdout is buffered and terminated at a
 * 30 s wall-clock timeout.  Output is parsed from JSONL format.
 *
 * Unified output schema:
 * {
 *   target, port, service, success, vulnerabilities: [{id, name, severity, host, matched_url}],
 *   sessionId: null, rawOutput: '', error | null, adapter
 * }
 */
class NucleiAdapter extends BaseAdapter {
  constructor(options = {}) {
    super('nuclei');
    this.nucleiPath = options.nucleiPath || this._findNuclei();
    this.templatesPath = options.templatesPath || './nuclei-templates';
    this.severity = options.severity || ['low', 'medium', 'high', 'critical'];
    this.timeoutMs = options.timeoutMs || 30000;
    this.concurrent = options.concurrent || 25;
    this._db = options.db || null;
    this._scanId = options.scanId || null;
  }

  async _doExecute({ target, port, service, options }) {
    // Check if nuclei binary exists before attempting scan
    if (!this._nucleiChecked) {
      if (fs.existsSync(this.nucleiPath)) {
        this._nucleiChecked = true;
      } else {
        // Try to find it via expanded path search
        const expandedPath = this._findNuclei();
        if (fs.existsSync(expandedPath)) {
          this.nucleiPath = expandedPath;
          this._nucleiChecked = true;
        } else {
          logger.warningColored('Nuclei', `nuclei binary not found. Install: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`);
          return this._makeResult({ target, port, service: 'http', success: false, error: 'nuclei not installed' });
        }
      }
    }

    // Skip if no HTTP/HTTPS ports discovered by Nmap
    const openPorts = options.openPorts || [];
    const hasHttp = openPorts.some(p =>
      p.port > 0 && (p.service || '').toLowerCase().match(/http|https|web|www/)
    );
    if (openPorts.length > 0 && !hasHttp) {
      logger.warningColored('Nuclei', `${target} — no HTTP/HTTPS services discovered. Skipping.`);
      return this._makeResult({ target, port, service: 'http', success: false, error: 'No HTTP/HTTPS services discovered' });
    }

    const effectivePort = port > 0 ? port : 80;
    const url = `http${effectivePort === 443 ? 's' : ''}://${target}:${effectivePort}`;
    const severityFlag = Array.isArray(this.severity)
      ? `-severity ${this.severity.join(',')}`
      : `-severity ${this.severity}`;

    const args = [
      '-u', url,
      '-jsonl',
      '-timeout', '10',
      '-retries', '2',
      '-concurrency', String(this.concurrent),
      severityFlag,
      '-silent',
      '-disable-update-check'
    ];

    logger.infoColored('Nuclei', `Scanning ${url} (port ${port})`);

    try {
      const { stdout, stderr, exitCode } = await this._spawnTool(
        [this.nucleiPath, ...args],
        this.timeoutMs
      );
      const exitCodeNum = exitCode ?? 0;

      if (exitCodeNum !== 0 && !stdout) {
        logger.warningColored('Nuclei',
          `${url} exited with code ${exitCodeNum}${stderr ? ': ' + stderr.trim() : ''}`);
      }

      const matches = this._parseJsonl(stdout);
      if (matches.length) {
        logger.warningColored('Nuclei', `${url} — ${matches.length} finding(s)`);
      }

      this._persistMatches(target, port, service, matches);

      return this._makeResult({
        target,
        port,
        service: service || 'http',
        success: matches.length > 0,
        vulnerabilities: matches.map(this._normalizeMatch),
        rawOutput: stdout
      });
    } catch (err) {
      logger.alertColored('Nuclei', `${url} error: ${err.message}`);
      return this._makeResult({ target, port, service, error: err.message });
    }
  }

  /** Parse JSONL output into plain objects, tolerating partial lines. */
  _parseJsonl(stdout) {
    const results = [];
    for (const line of stdout.split('\n')) {
      if (!line.trim()) continue;
      try {
        results.push(JSON.parse(line));
      } catch { /* skip non-JSON lines */ }
    }
    return results;
  }

  _normalizeMatch(match) {
    return {
      id: match.templateID || match.template_id || `nuclei-${Date.now()}`,
      name: match.info?.name || match.templateName || 'unknown',
      severity: match.info?.severity || match.severity || 'info',
      host: match.host || null,
      matched_url: match.matched_at || match.matched_url || null,
      tags: match.info?.tags || []
    };
  }

  _persistMatches(target, port, service, matches) {
    if (!this._db || !this._scanId) return;
    try {
      for (const m of matches) {
        this._db.addResultWithVulnerability(this._scanId, {
          port,
          status: 'open',
          service: service || 'http',
          vulnerability: m.info?.name || 'nuclei finding',
          cve_id: m.info?.classification?.cve_id || null,
          confidence: this._severityConfidence(m.info?.severity)
        });
      }
    } catch (dbErr) {
      logger.warningColored('Nuclei', `DB write failed: ${dbErr.message}`);
    }
  }

  _severityConfidence(severity) {
    const map = { critical: 0.95, high: 0.85, medium: 0.65, low: 0.4, info: 0.2 };
    return map[severity?.toLowerCase()] || 0.5;
  }

  _findNuclei() {
    const candidates = [
      'nuclei',
      '/usr/bin/nuclei',
      '/usr/local/bin/nuclei',
      `${process.env.HOME || '/home/am3d'}/go/bin/nuclei`,
      '/snap/bin/nuclei'
    ];
    for (const c of candidates) {
      if (fs.existsSync(c)) return c;
    }
    // Fall back to PATH — spawn will fail gracefully if not found
    return 'nuclei';
  }
}

NucleiAdapter.validateOutput = (result) => {
  const missing = ['target', 'port', 'adapter'].filter(
    (f) => result[f] == null
  );
  if (missing.length) throw new TypeError(`NucleiAdapter missing fields: ${missing.join(', ')}`);
};

export default NucleiAdapter;
