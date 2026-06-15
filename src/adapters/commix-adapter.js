import logger from '../utils/logger.js';
import BaseAdapter from './base-adapter.js';

/**
 * CommixAdapter — OS Command Injection via commix CLI.
 *
 * Unified output schema:
 * {
 *   target, port, service: 'http', success,
 *   vulnerabilities: [{id, name, severity, description}],
 *   sessionId: null, rawOutput, error | null, adapter
 * }
 */
class CommixAdapter extends BaseAdapter {
  constructor(options = {}) {
    super('commix');
    this.commixPath = options.commixPath || this._findCommix();
    this.timeoutMs = options.timeoutMs || 60_000;
    this._db = options.db || null;
    this._scanId = options.scanId || null;
  }

  async _doExecute({ target, port, service, options = {} }) {
    // Skip if no HTTP/HTTPS ports discovered by Nmap
    const openPorts = options.openPorts || [];
    const hasHttp = openPorts.some(p =>
      p.port > 0 && (p.service || '').toLowerCase().match(/http|https|web|www/)
    );
    if (openPorts.length > 0 && !hasHttp) {
      logger.warningColored('Commix', `${target} — no HTTP/HTTPS services discovered. Skipping.`);
      return this._makeResult({ target, port, service: 'http', success: false, error: 'No HTTP/HTTPS services discovered' });
    }

    const effectivePort = port > 0 ? port : 80;
    const url = options.url || `http${effectivePort === 443 ? 's' : ''}://${target}:${effectivePort}`;
    const param = options.parameter || '*';

    const args = [
      '--url', url,
      '--batch',
      '--output-dir', `/tmp/commix-${Date.now()}`,
      '--level', String(options.level || 1),
      '--risk', String(options.risk || 1),
      '--dbs',
      '--technique=', options.technique || 'BEUSTQ'
    ];

    logger.infoColored('Commix', `Testing ${url} parameter=${param}`);

    try {
      const { stdout, stderr, exitCode, timedOut } = await this._spawnTool([this.commixPath, ...args], this.timeoutMs);

      if (timedOut) {
        return this._makeResult({ target, port, service: 'http', success: false, error: 'Commix timed out' });
      }

      const isVulnerable = (/vulnerable/i.test(stdout + stderr) || /injectable/i.test(stdout + stderr) || /command.?injection/i.test(stdout + stderr));
      const vulns = isVulnerable ? [{
        id: `commix-${Date.now()}`,
        name: `OS Command Injection detected on ${url}`,
        severity: 'critical',
        description: stdout.replace(/\n/g, ' ').substring(0, 500)
      }] : [];

      this._persist(target, port, service, vulns);

      return this._makeResult({
        target, port, service: 'http',
        success: isVulnerable,
        vulnerabilities: vulns,
        rawOutput: stdout
      });

    } catch (err) {
      logger.alertColored('Commix', `${url} error: ${err.message}`);
      return this._makeResult({ target, port, service: 'http', error: err.message });
    }
  }

  _persist(target, port, service, vulns) {
    if (!this._db || !this._scanId) return;
    try {
      for (const v of vulns) {
        this._db.addResultWithVulnerability(this._scanId, {
          port, status: 'open', service, vulnerability: v.name,
          cve_id: null, exploit_url: null, confidence: 0.85
        });
      }
    } catch (dbErr) {
      if (dbErr instanceof Error) logger.warningColored('CommixAdapter', `DB write failed: ${dbErr.message}`);
    }
  }

  _findCommix() {
    for (const c of ['commix', '/usr/bin/commix.py', '/usr/local/bin/commix.py']) {
      if (binaryExists(c)) return c;
    }
    return 'commix';
  }
}

function binaryExists(p) {
  try {
    const { execSync } = require('child_process');
    execSync(`which "${p}" 2>/dev/null`, { stdio: 'ignore' });
    return true;
  } catch { return false; }
}

CommixAdapter.validateOutput = (result) => {
  const missing = ['target', 'adapter'].filter(f => result[f] == null);
  if (missing.length) throw new TypeError(`CommixAdapter missing fields: ${missing.join(', ')}`);
};

export default CommixAdapter;
