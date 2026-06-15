import logger from '../utils/logger.js';
import BaseAdapter from './base-adapter.js';

/**
 * FFuFAdapter — directory / web-fuzzing via ffuf CLI.
 *
 * Unified output schema:
 * {
 *   target, port, service: 'http', success,
 *   vulnerabilities: [{id, name, severity, matched_url}],
 *   sessionId: null, rawOutput, error | null, adapter
 * }
 */
class FFuFAdapter extends BaseAdapter {
  constructor(options = {}) {
    super('ffuf');
    this.ffufPath = options.ffufPath || this._findFfuf();
    this.wordlists = {
      common: options.wordlistPath || '/usr/share/seclists/Discovery/Web-Content/common.txt',
      big: options.bigWordlistPath || '/usr/share/seclists/Discovery/Web-Content/big.txt'
    };
    this.timeoutMs = options.timeoutMs || 60_000;
  }

  async _doExecute({ target, port, service, options = {} }) {
    // Skip if no HTTP/HTTPS ports discovered by Nmap
    const openPorts = options.openPorts || [];
    const hasHttp = openPorts.some(p =>
      p.port > 0 && (p.service || '').toLowerCase().match(/http|https|web|www/)
    );
    if (openPorts.length > 0 && !hasHttp) {
      logger.warningColored('FFuF', `${target} — no HTTP/HTTPS services discovered. Skipping.`);
      return this._makeResult({ target, port, service: 'http', success: false, error: 'No HTTP/HTTPS services discovered' });
    }

    // If no open port discovered, try default web ports
    const effectivePort = port > 0 ? port : 80;
    const scheme = effectivePort === 443 ? 'https' : 'http';
    const baseUrl = `${scheme}://${target}:${effectivePort}`;
    const wordlist = options.wordlist || this.wordlists.common;

    const outFile = `/tmp/ffuf-${Date.now()}.json`;
    const args = [
      '-u', `${baseUrl}/FUZZ`,
      '-w', wordlist,
      '-o', outFile,
      '-of', 'json',
      '-t', String(options.concurrent || 50),
      '-mc', '200,204,301,302,307,401,403,500',
      '-silent'
    ];

    if (options.extraArgs) args.push(...options.extraArgs);

    logger.infoColored('FFuF', `Fuzzing ${baseUrl} with ${wordlist}`);

    try {
      const { stdout, stderr, exitCode, timedOut } = await this._spawnTool([this.ffufPath, ...args], this.timeoutMs);

      if (timedOut) {
        return this._makeResult({ target, port, service: 'http', success: false, error: 'FFuF timed out' });
      }

      const results = this._parseJsonlResult(stdout, outFile);
      logger.successColored('FFuF', `${baseUrl} — ${results.length} path(s) found`);

      return this._makeResult({
        target, port, service: 'http',
        success: results.length > 0,
        vulnerabilities: results,
        rawOutput: stdout
      });

    } catch (err) {
      logger.alertColored('FFuF', `${baseUrl} error: ${err.message}`);
      return this._makeResult({ target, port, service: 'http', error: err.message });
    } finally {
      try { const fs = await import('fs'); fs.promises.rm(outFile).catch(() => {}); } catch {}
    }
  }

  _parseJsonlResult(stdout, _outFile) {
    const results = [];
    try {
      const json = JSON.parse(stdout);
      const resultsArr = json.results || [];
      for (const r of resultsArr) {
        results.push({
          id: `ffuf-${Date.now()}-${Math.random().toString(36).slice(2)}`,
          name: r.FUZZ || r.url || 'FFuF finding',
          severity: 'info',
          matched_url: r.url || r.FUZZ || null,
          port: r.status
        });
      }
    } catch {
      // fallback: parse raw lines
      for (const line of stdout.split('\n').filter(Boolean)) {
        const m = line.match(/\[Status:\s*(\d+)\]\s+(.*)/);
        if (m) {
          results.push({
            id: `ffuf-raw-${Math.random().toString(36).slice(2)}`,
            name: m[2],
            severity: 'info',
            matched_url: m[2].match(/(https?:\/\/[^\s]+)/)?.[1] || null,
            port: parseInt(m[1], 10)
          });
        }
      }
    }
    return results;
  }

  _findFfuf() {
    for (const c of ['ffuf', '/usr/bin/ffuf', '/usr/local/bin/ffuf']) {
      if (binaryExists(c)) return c;
    }
    return 'ffuf';
  }
}

function binaryExists(p) {
  try {
    const { execSync } = require('child_process');
    execSync(`which "${p}" 2>/dev/null`, { stdio: 'ignore' });
    return true;
  } catch { return false; }
}

FFuFAdapter.validateOutput = (result) => {
  const missing = ['target', 'adapter'].filter(f => result[f] == null);
  if (missing.length) throw new TypeError(`FFuFAdapter missing fields: ${missing.join(', ')}`);
};

export default FFuFAdapter;
