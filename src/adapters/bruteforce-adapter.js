import { BruteEngine } from '../intelligence/brute-engine.js';
import ScanDatabase from '../database/index.js';
import logger from '../utils/logger.js';
import BaseAdapter from './base-adapter.js';

/**
 * BruteForceAdapter — wraps {@link BruteEngine}.
 *
 * Attempts credential strength testing via the engine's protocol
 * dispatcher (`assess(target, port)`). Should only be run as a fallback when
 * exploit-based paths return no candidates.
 *
 * Unified output schema:
 * {
 *   target, port, service, success, vulnerabilities: [],
 *   sessionId: null, rawOutput: '', error | null, adapter
 * }
 */
class BruteForceAdapter extends BaseAdapter {
  constructor(options = {}) {
    super('bruteforce');
    /** @type {BruteEngine} */
    this.engine = new BruteEngine({
      maxAttempts: options.maxAttempts || 10,
      timeout: options.timeout || 5000
    });
    this._db = options.db || null;
    this._scanId = options.scanId || null;
  }

  async _doExecute({ target, port, service, options }) {
    const forceProtocol = options?.protocol || null; // override: 'ssh' | 'ftp' | …

    try {
      if (forceProtocol) {
        // Bypass port-based heuristic, force a specific protocol
        const result = await this._forceProtocol(target, port, forceProtocol);
        this._persist(target, port, service, result);
        return this._makeResult({
          target, port, service: forceProtocol, ...result
        });
      }

      const result = await this.engine.assess(target, port);
      const resolvedService = result.service || service || this.engine.getServiceType(port) || 'unknown';
      this._persist(target, port, resolvedService, result);

      if (result.success) {
        logger.successColored('BruteForce',
          `${target}:${port} (${resolvedService}) — ${result.user}:${result.password}`);
      } else {
        logger.warningColored('BruteForce',
          `${target}:${port} (${resolvedService}) — no valid credentials found`);
      }

      return this._makeResult({
        target,
        port,
        service: resolvedService,
        success: result.success || false,
        rawOutput: JSON.stringify(result)
      });
    } catch (err) {
      logger.alertColored('BruteForce', `${target}:${port} error: ${err.message}`);
      return this._makeResult({ target, port, service, error: err.message });
    }
  }

  async _forceProtocol(target, port, protocol) {
    switch (protocol.toLowerCase()) {
      case 'ssh':
        return this.engine.testSSH(target, port);
      case 'vnc':
        return this.engine.testVNC(target, port);
      case 'mysql':
        return this.engine.testMySQL(target, port);
      case 'telnet':
        return this.engine.testTelnet(target, port);
      default:
        logger.warningColored('BruteForce', `No brute-force method for protocol: ${protocol}`);
        return { success: false, service: protocol };
    }
  }

  _persist(target, port, service, result) {
    if (!this._db || !this._scanId) return;
    try {
      if (result.success) {
        this._db.addResultWithVulnerability(this._scanId, {
          port,
          status: 'open',
          service,
          vulnerability: 'Weak / default credentials discovered',
          confidence: 0.9
        });
      }
    } catch (dbErr) {
      logger.warningColored('BruteForce', `DB write failed: ${dbErr.message}`);
    }
  }
};

BruteForceAdapter.validateOutput = (result) => {
  const missing = ['target', 'port', 'adapter'].filter(
    (f) => result[f] == null
  );
  if (missing.length) throw new TypeError(`BruteForceAdapter missing fields: ${missing.join(', ')}`);
};

export default BruteForceAdapter;
