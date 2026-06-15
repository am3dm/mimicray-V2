import MsfBridge from '../intelligence/msf-bridge.js';
import ScanDatabase from '../database/index.js';
import logger from '../utils/logger.js';
import BaseAdapter from './base-adapter.js';

/**
 * MetasploitAdapter — wraps {@link MsfBridge} and feeds it into the unified
 * adapter pipeline.
 *
 * Exposes two modes:
 *  - confirmAndExecute (default) — runs `MsfBridge.confirmAndExecute()`
 *  - searchOnly             — searches msfconsole without executing
 *
 * Unified output schema:
 * {
 *   target, port, service, success, vulnerabilities: [],
 *   sessionId | null, rawOutput: '', error | null, adapter
 * }
 */
class MetasploitAdapter extends BaseAdapter {
  constructor(options = {}) {
    super('metasploit');
    /** @type {MsfBridge} */
    this.bridge = new MsfBridge({
      lhost: options.lhost || null,
      lport: options.lport,
      payloadDir: options.payloadDir,
      timeout: options.timeout
    });
    this._db = options.db || null;
    this._scanId = options.scanId || null;
    this._autoConfirm = options.autoConfirm ?? true;
  }

  /** Execute the adapter (confirm-and-execute mode). */
  async _doExecute({ target, port, service, options = {} }) {
    const msfPath = options.msfPath || null;
    const payloadType = options.payloadType || 'cmd/unix/interact';
    const searchOnly = options.searchOnly || false;

    // Activate / suppress the MsfBridge auto-confirm banner
    process.env.AUTO_EXPLOIT = this._autoConfirm ? 'true' : 'false';

    try {
      let result;
      if (searchOnly) {
        const { stdout, stderr } = await this._spawnTool(
          ['msfconsole', '-q', '-x', `search msf_path="${msfPath}" exit`]
        );
        await this.bridge.checkMsfConsoleAvailable();
        result = {
          success: this.bridge.getExecutionHistory().length > 0,
          searchStdout: stdout
        };
      } else {
        result = await this.bridge.confirmAndExecute(target, port, msfPath, payloadType);
      }
      process.env.AUTO_EXPLOIT = 'true';

      if (result.error && !result.success) {
        logger.warningColored('Metasploit', `${target}:${port} — ${result.error}`);
      } else if (result.success) {
        logger.successColored('Metasploit', `${target}:${port} — session ${result.sessionId}`);
      }

      this._maybePersist(target, port, service, result);

      return this._makeResult({
        target,
        port,
        service,
        success: result.success || false,
        sessionId: result.sessionId ?? null,
        rawOutput: result.forensicLog || result.searchStdout || '',
        error: result.error ?? null
      });
    } catch (err) {
      process.env.AUTO_EXPLOIT = 'true';
      logger.alertColored('Metasploit', `${target}:${port} error: ${err.message}`);
      return this._makeResult({ target, port, service, error: err.message });
    }
  }

  _maybePersist(target, port, service, result) {
    if (!this._db || !this._scanId) return;
    try {
      this._db.addResultWithVulnerability(this._scanId, {
        port,
        status: result.success ? 'exploited' : 'open',
        service,
        vulnerability: result.success ? 'Metasploit exploit succeeded' : 'Exploit attempt completed',
        cve_id: null,
        exploit_url: null,
        confidence: result.success ? 0.95 : 0.3
      });
    } catch (dbErr) {
      logger.warningColored('Metasploit', `DB write failed: ${dbErr.message}`);
    }
  }

  /** Shortcut: run search+suggest from already-found exploits. */
  async searchModule(service, version) {
    const engine = await import('../intelligence/exploit-engine.js');
    const engine_ = engine.ExploitEngine || engine.default;
    const engines = new engine_();
    return engines.searchExploits(service, version);
  }

  /** Detect and confirm before executing explicitly. */
  async detectModule(target, port) {
    return {
      ...(await this.bridge.getMsfModuleInfo()),
      target,
      port
    };
  }
}

MetasploitAdapter.validateOutput = (result) => {
  const missing = ['target', 'port', 'adapter'].filter(
    (f) => result[f] == null
  );
  if (missing.length) throw new TypeError(`MetasploitAdapter missing fields: ${missing.join(', ')}`);
};

export default MetasploitAdapter;
