import { spawn } from 'child_process';
import { killProcess } from '../utils/child-spawn.js';
import logger from '../utils/logger.js';
import BaseAdapter from './base-adapter.js';

/**
 * PacuAdapter — AWS security assessment via Pacu framework CLI.
 * Modules: enum_ec2, enum_s3, privesc_scan, exfil_s3
 */
class PacuAdapter extends BaseAdapter {
  constructor(options = {}) {
    super('pacu');
    this.pacuPath = options.pacuPath || this._findPacu();
    this.timeoutMs = options.timeoutMs || 60_000;
    this._db = options.db || null;
    this._scanId = options.scanId || null;
  }

  async _doExecute({ target, port, service, options = {} }) {
    const session = options.session || `scan-${Date.now()}`;
    const module = options.module || 'privesc_scan';
    const args = [
      '--session', session,
      '--module-name', module,
      '--region', options.region || 'us-east-1',
      '--key', options.accessKeyId || process.env.AWS_ACCESS_KEY_ID || '',
      '--secret', options.secretAccessKey || process.env.AWS_SECRET_ACCESS_KEY || '',
      '--session-token', process.env.AWS_SESSION_TOKEN || ''
    ].filter(Boolean);

    logger.infoColored('PacuAdapter', `Module: ${module} session: ${session}`);

    try {
      const { stdout, stderr, timedOut } = await this._spawnTool([this.pacuPath, ...args], this.timeoutMs);

      if (timedOut) {
        return this._makeResult({ target, port, service: 'aws', success: false, error: 'Pacu timed out' });
      }

      const vulns = this._parseOutput(stdout);
      return this._makeResult({
        target, port, service: 'aws',
        success: vulns.length > 0,
        vulnerabilities: vulns,
        rawOutput: stdout
      });

    } catch (err) {
      logger.alertColored('PacuAdapter', `${target} — ${err.message}`);
      return this._makeResult({ target, port, service: 'aws', error: err.message });
    }
  }

  _parseOutput(stdout) {
    const findings = [];
    const lines = stdout.split('\n');
    for (const line of lines) {
      if (line.match(/(?:found|detected|vulnerable|privilege)/i)) {
        findings.push({
          id: `pacu-${Date.now()}-${findings.length}`,
          name: line.trim(),
          severity: 'high'
        });
      }
    }
    return findings;
  }

  _findPacu() {
    for (const c of ['pacu', '/usr/local/bin/pacu', '/opt/pacu/pacu.py']) {
      if (binaryExists(c)) return c;
    }
    return 'pacu';
  }
}

function binaryExists(p) {
  try {
    const { execSync } = require('child_process');
    execSync(`which "${p}" 2>/dev/null`, { stdio: 'ignore' });
    return true;
  } catch { return false; }
}
PacuAdapter.validateOutput = (result) => {
  const missing = ['target', 'adapter'].filter(f => result[f] == null);
  if (missing.length) throw new TypeError(`PacuAdapter missing fields: ${missing.join(', ')}`);
};
export default PacuAdapter;
