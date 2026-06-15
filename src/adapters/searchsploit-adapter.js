import { exec } from 'child_process';
import { promisify } from 'util';
import ScanDatabase from '../database/index.js';
import logger from '../utils/logger.js';
import BaseAdapter from './base-adapter.js';

const execAsync = promisify(exec);

/**
 * SearchSploitAdapter — ExploitDB search via searchsploit CLI.
 *
 * Unified output schema:
 * {
 *   target, port, service, success,
 *   vulnerabilities: [{id, name, severity, exploit_url}],
 *   sessionId: null, rawOutput, error | null, adapter
 * }
 */
class SearchSploitAdapter extends BaseAdapter {
  constructor(options = {}) {
    super('searchsploit');
    this.type = options.type || 'edb-id';
    this.typeTitle = options.typeTitle || false;
    this.timeoutMs = options.timeoutMs || 30_000;
    this._db = options.db || null;
    this._scanId = options.scanId || null;
  }

  async _doExecute({ target, port, service, options = {} }) {
    const query = options.query || `${service} ${options.version || ''}`.trim();
    logger.infoColored('SearchSploit', `Searching ExploitDB: "${query}"`);

    try {
      const { stdout } = await execAsync(
        `searchsploit -c --json "${query}" 2>/dev/null || searchsploit "${query}" 2>/dev/null`
      );
      const exploits = this._parseJsonOutput(stdout);
      logger.successColored('SearchSploit', `${exploits.length} result(s)`);

      this._persist(target, port, service, exploits);
      return this._makeResult({ target, port, service, success: exploits.length > 0, vulnerabilities: exploits, rawOutput: stdout });

    } catch (err) {
      logger.alertColored('SearchSploit', `${query} error: ${err.message}`);
      return this._makeResult({ target, port, service, error: err.message });
    }
  }

  _parseJsonOutput(stdout) {
    try {
      const json = JSON.parse(stdout);
      return (json.RESULTS || json.results || []).map(r => ({
        id: r.EBD_ID || r['EDB-ID'] || r.edb_id || `searchsploit-${Date.now()}`,
        name: r.TITLE || r.title || (r.Exploit ? [r.Exploit.Platform, r.Exploit.Type].filter(Boolean).join(' ') : 'ExploitDB entry'),
        severity: r.SEVERITY || 'medium',
        exploit_url: r.URL || r.url || null
      }));
    } catch {
      // Fallback: parse text output
      const exploits = [];
      const lines = stdout.split('\n');
      for (const line of lines) {
        const m = line.match(/\[(\d+)\]/);
        if (m) {
          exploits.push({
            id: `edb-${m[1]}`,
            name: line.replace(/\[.+\]\s*/, '').trim(),
            severity: 'medium',
            exploit_url: `https://www.exploit-db.com/exploits/${m[1]}`
          });
        }
      }
      return exploits;
    }
  }

  _persist(target, port, service, exploits) {
    if (!this._db || !this._scanId) return;
    try {
      for (const e of exploits.slice(0, 5)) {
        this._db.addResultWithVulnerability(this._scanId, {
          port, status: 'open', service, vulnerability: e.name, cve_id: e.id, exploit_url: e.exploit_url, confidence: 0.7
        });
      }
    } catch (dbErr) {
      if (dbErr instanceof Error) logger.warningColored('SearchSploitAdapter', `DB write failed: ${dbErr.message}`);
    }
  }
}

SearchSploitAdapter.validateOutput = (result) => {
  const missing = ['target', 'adapter'].filter(f => result[f] == null);
  if (missing.length) throw new TypeError(`SearchSploitAdapter missing fields: ${missing.join(', ')}`);
};

export default SearchSploitAdapter;
