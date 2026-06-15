import { spawn } from 'child_process';
import logger from '../utils/logger.js';
import BaseAdapter from './base-adapter.js';

/**
 * NetExecAdapter — lateral movement assessment / Pass-The-Hash via NetExec (CrackMapExec).
 * Supports: smb, ssh, winrm, ldap, rdp, mysql, mssql
 */
class NetExecAdapter extends BaseAdapter {
  constructor(options = {}) {
    super('netexec');
    this.netexecPath = options.netexecPath || this._findNetexec();
    this.timeoutMs = options.timeoutMs || 60_000;
    this._db = options.db || null;
    this._scanId = options.scanId || null;
  }

  async _doExecute({ target, port, service, options = {} }) {
    const protocol = options.protocol || 'smb';
    const username = options.username || '';
    const password = options.password || '';
    const hash = options.hash || '';

    const args = [protocol, target];
    if (hash) { args.push('-H', hash); }
    else { args.push('-u', username, '-p', password); }

    const extra = options.extraArgs || [];
    if (extra.length) args.push(...extra);

    logger.infoColored('NetExec', `Executing: ${this.netexecPath} ${args.join(' ')}`);

    try {
      const { stdout, stderr, timedOut } = await this._spawnTool([this.netexecPath, ...args], this.timeoutMs);

      if (timedOut) {
        return this._makeResult({ target, port, service: protocol, success: false, error: 'NetExec timed out' });
      }

      const findings = this._parseOutput(stdout, target, port);
      return this._makeResult({
        target, port, service: protocol,
        success: findings.length > 0,
        vulnerabilities: findings,
        rawOutput: stdout
      });

    } catch (err) {
      logger.alertColored('NetExec', `${target}:${port} — ${err.message}`);
      return this._makeResult({ target, port, service: protocol, error: err.message });
    }
  }

  _parseOutput(stdout, target, port) {
    const findings = [];
    const credRegex = /\[\+\]\s*(.*?):(.*?):.*(?:pwn3d|Pwn3d)/gm;
    // Detect pwning patterns
    const lines = stdout.split('\n');
    for (const line of lines) {
      if (line.includes('[+]') || line.includes('pwn3d')) {
        findings.push({
          id: `netexec-${Date.now()}-${findings.length}`,
          name: line.replace(/\[.*?\]\s*/, '').trim(),
          severity: 'high',
          matched_url: target,
          port
        });
      }
    }
    return findings;
  }

  _findNetexec() {
    for (const c of ['nxc', 'netexec', '/usr/bin/nxc', '/usr/local/bin/nxc']) {
      if (binaryExists(c)) return c;
    }
    return 'nxc';
  }
}

function binaryExists(p) {
  try {
    const { execSync } = require('child_process');
    execSync(`which "${p}" 2>/dev/null`, { stdio: 'ignore' });
    return true;
  } catch { return false; }
}

NetExecAdapter.validateOutput = (result) => {
  const missing = ['target', 'adapter'].filter(f => result[f] == null);
  if (missing.length) throw new TypeError(`NetExecAdapter missing fields: ${missing.join(', ')}`);
};

export default NetExecAdapter;
