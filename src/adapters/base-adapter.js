import { spawn } from 'child_process';
import { timeoutBuffer } from '../utils/child-spawn.js';
import logger from '../utils/logger.js';

/**
 * BaseAdapter — abstract ESM base class for all tool adapters.
 *
 * Each adapter wraps an existing engine, normalises its output to the unified
 * schema, and logs through the project logger.  Child-process-based adapters
 * must delegate to _spawnTool(); engine-wrapped adapters call _doExecute().
 *
 * Unified output schema:
 * {
 *   target, port, service,
 *   success: boolean,
 *   vulnerabilities: [],
 *   sessionId: null,
 *   rawOutput: '',
 *   error: null
 * }
 */
class BaseAdapter {
  /** @param {string} toolName */
  constructor(toolName) {
    this.toolName = toolName;
  }

  /**
   * Public entry point for adapter execution.
   * Calls bootstrap() first, then _doExecute(), then teardown() in a finally block.
   * Sub-classes that need daemon lifecycle (e.g. ZAP, SQLmap) override bootstrap()/teardown().
   */
  async execute(params) {
    const { target, port, service, options } = this._parseParams(params);

    // --- Lifecycle: bootstrap (daemon start, if needed) ---
    // Default: no-op. Override in API-based adapters.
    try { await this.bootstrap?.(); } catch (bErr) {
      logger?.alertColored?.('BaseAdapter', `[${this.toolName}] bootstrap failed: ${bErr.message}`);
      // Still proceed — some tools work without daemon
    }

    try {
      const result = await this._doExecute({ target, port, service, options });
      BaseAdapter.validateOutput(result);
      return result;
    } finally {
      // --- Lifecycle: teardown (always runs, even on error) ---
      try { await this.teardown?.(); } catch (tErr) {
        logger?.alertColored?.('BaseAdapter', `[${this.toolName}] teardown warning: ${tErr.message}`);
      }
    }
  }

  /** Sub-classes must override. */
  // eslint-disable-next-line no-unused-vars
  async _doExecute({ target, port, service, options }) {
    throw new Error(`_doExecute() must be implemented by ${this.toolName}Adapter`);
  }

  /** ---------- helpers ---------- */

  /**
   * Run an external CLI tool and capture stdout/stderr with a wall-clock timeout.
   * Never pipes raw output to the terminal.
   *
   * @param {string[]} cmd           argv array (first element = executable)
   * @param {number}  [timeoutMs=30000]
   * @returns {{ stdout: string, stderr: string, exitCode: number | null }}
   */
  _spawnTool(cmd, timeoutMs = 30000) {
    const useProxy = process.env.USE_PROXY === '1';
    const finalCmd = useProxy ? ['proxychains4', ...cmd] : cmd;
    return timeoutBuffer(finalCmd, { timeoutMs });
  }

  /** Normalise / validate the adapter parameters from the caller. */
  _parseParams(params) {
    if (!params?.target) throw new Error('target is required');
    if (params.port == null) throw new Error('port is required');
    return {
      target: String(params.target),
      port: Number(params.port),
      service: params.service != null ? String(params.service) : null,
      options: params.options || {}
    };
  }

  /**
   * Default schema validation — sub-classes may override.
   * @param {import('./base-adapter.js#AdapterSchema')} result
   */
  static validateOutput(_result) {
    // sub-classes add field presence checks here
  }

  /** Build the canonical result object. */
  _makeResult({ target, port, service, success, vulnerabilities, sessionId, rawOutput, error } = {}) {
    return {
      target,
      port,
      service: service || null,
      success: success ?? false,
      vulnerabilities: vulnerabilities || [],
      sessionId: sessionId ?? null,
      rawOutput: rawOutput || '',
      error: error ?? null,
      adapter: this.toolName
    };
  }
}

export default BaseAdapter;

/** JSON-Schema-like type hint for generated docs / intellisense */
/**
 * @typedef {object} AdapterSchema
 * @property {string}   target
 * @property {number}   port
 * @property {string|null} service
 * @property {boolean}  success
 * @property {unknown[]} vulnerabilities
 * @property {string|null} sessionId
 * @property {string}   rawOutput
 * @property {string|null} error
 * @property {string}   adapter
 */
