import { parseStringPromise } from 'xml2js';
import logger from '../utils/logger.js';
import BaseAdapter from './base-adapter.js';

/**
 * NmapAdapter — wraps `nmap` via `-oX -` (XML to stdout) and xml2js.
 *
 * ⚠️ Memory constraint: xml2js loads the full XML document into memory.
 * For Single IP this is fine. For /24-scale scans future work must switch
 * to a streaming XML parser (`sax` or `node-expat`). A --max-output-size
 * guard is applied to prevent OOM.
 *
 * Unified output schema:
 * {
 *   target, port: 0, service: 'nmap', success,
 *   vulnerabilities: [{id, name, severity, port, service}],
 *   sessionId: null, rawOutput, error | null, adapter
 * }
 */
class NmapAdapter extends BaseAdapter {
  constructor(options = {}) {
    super('nmap');
    this.nmapPath = this._findNmap();
    this.maxOutputSize = options.maxOutputSize || 10 * 1024 * 1024; // 10 MiB guard
    this._db = options.db || null;
    this._scanId = options.scanId || null;
  }

  async _doExecute({ target, port, service, options = {} }) {
    const scanType = options.scanType || '-sT';
    const portsArg = options.ports ? `-p ${options.ports}` : '';
    const extraFlags = options.extraFlags || '';

    const args = ['-Pn', '-oX', '-', scanType];
    if (portsArg) args.push(portsArg);
    if (extraFlags) args.push(...extraFlags.split(' '));
    args.push(target);

    logger.infoColored('Nmap', `Scanning ${target} (${scanType} ${portsArg})`);

    try {
      const { stdout, stderr, exitCode, timedOut } = await this._spawnTool(
        [this.nmapPath, ...args],
        options.timeoutMs || 120_000
      );

      if (timedOut) {
        return this._makeResult({
          target, port: 0, service: 'nmap',
          success: false, error: 'Nmap scan timed out', rawOutput: stdout
        });
      }

      if (stdout.length > this.maxOutputSize) {
        return this._makeResult({
          target, port: 0, service: 'nmap',
          success: false,
          error: `XML output exceeds ${this.maxOutputSize} bytes — switch to sax streaming parser`,
          rawOutput: stdout.substring(0, 1024)
        });
      }

      const parsed = await parseStringPromise(stdout, { explicitArray: false });

      if (!parsed || !parsed.nmaprun) {
        logger.warningColored('Nmap', `${target} — empty or unparseable XML output`);
        return this._makeResult({
          target, port: 0, service: 'nmap', success: false,
          error: 'nmap returned empty or invalid XML', rawOutput: stdout.substring(0, 512)
        });
      }

      if (exitCode !== 0 && !parsed.nmaprun?.host) {
        logger.warningColored('Nmap', `${target} exited ${exitCode}: ${stderr}`);
        return this._makeResult({
          target, port: 0, service: 'nmap', success: false,
          error: stderr || `nmap exited ${exitCode}`, rawOutput: stdout
        });
      }

      const results = this._parseNmapRun(parsed.nmaprun || {});
      logger.successColored('Nmap', `${target} — ${results.length} finding(s)`);

      this._persist(target, results);

      return this._makeResult({
        target, port: 0, service: 'nmap',
        success: results.length > 0,
        vulnerabilities: results,
        rawOutput: stdout
      });

    } catch (err) {
      logger.alertColored('Nmap', `${target} error: ${err.message}`);
      return this._makeResult({ target, port: 0, service: 'nmap', error: err.message });
    }
  }

  _parseNmapRun(nmaprun) {
    const results = [];
    const hosts = Array.isArray(nmaprun.host) ? nmaprun.host : [nmaprun.host].filter(Boolean);

    for (const host of hosts) {
      const addr = host.address
        ? (Array.isArray(host.address) ? host.address : [host.address])
          .find(a => a.$?.addrtype === 'ipv4')?.$?.addr
          || 'unknown'
        : 'unknown';

      const portsEl = host.ports;
      if (!portsEl?.port) continue;

      const ports = Array.isArray(portsEl.port) ? portsEl.port : [portsEl.port];
      for (const p of ports) {
        if ((p.state?.$?.state || '') !== 'open') continue;

        const portId = parseInt(p.$?.portid || 0, 10);
        const svcName = p.service?.$?.name || 'unknown';
        const version = [p.service?.$?.product, p.service?.$?.version, p.service?.$?.extrainfo]
          .filter(Boolean).join(' ');

        results.push({
          id: `nmap-${addr}-${portId}`,
          name: `${svcName} on port ${portId}`,
          severity: portId < 1024 ? 'info' : 'info',
          port: portId,
          service: svcName,
          version: version || null,
          host: addr
        });
      }
    }
    return results;
  }

  _findNmap() {
    const candidates = ['nmap', '/usr/bin/nmap', '/usr/local/bin/nmap'];
    for (const c of candidates) {
      if (binaryExists(c)) return c;
    }
    return 'nmap';
  }

  _persist(target, results) {
    if (!this._db || !this._scanId) return;
    try {
      for (const r of results) {
        this._db.addResult(this._scanId, r.port, 'open', r.service);
      }
    } catch (dbErr) {
      if (dbErr instanceof Error) logger.warningColored('NmapAdapter', `DB write failed: ${dbErr.message}`);
    }
  }
}

function binaryExists(p) {
  try {
    // execSync here is synchronous; only reachable at construction time
    const { execSync } = require('child_process');
    execSync(`which "${p}" 2>/dev/null`, { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

NmapAdapter.validateOutput = (result) => {
  const missing = ['target', 'adapter'].filter(f => result[f] == null);
  if (missing.length) throw new TypeError(`NmapAdapter missing fields: ${missing.join(', ')}`);
};

export default NmapAdapter;
