import logger from '../utils/logger.js';
import BaseAdapter from './base-adapter.js';

/**
 * RouterSploitAdapter — router / IoT security assessment via rsf.py CLI.
 *
 * Unified output schema:
 * {
 *   target, port, service, success,
 *   vulnerabilities: [{id, name, severity, matched_url}],
 *   sessionId: null, rawOutput, error | null, adapter
 * }
 */
class RouterSploitAdapter extends BaseAdapter {
  constructor(options = {}) {
    super('routersploit');
    this.rsfPath = options.rsfPath || this._findRsf();
    this.timeoutMs = options.timeoutMs || 120_000;
  }

  async _doExecute({ target, port, service, options = {} }) {
    const module = options.module || `scanners/autopwn`;
    const tmpScript = `/tmp/rsf-${Date.now()}.rc`;

    const scriptContent = `use ${module}\nset target ${target}\nset port ${port}\nrun\nexit\n`;
    await import('fs').then(fs => fs.writeFileSync(tmpScript, `use ${module}\nset target ${target}\nset port ${port}\nrun\nexit\n`));

    logger.infoColored('RouterSploit', `Module: ${module} on ${target}:${port}`);

    try {
      const { stdout, stderr, timedOut } = await this._spawnTool(
        [this.rsfPath, '-r', tmpScript],
        this.timeoutMs
      );

      if (timedOut) {
        return this._makeResult({ target, port, service, success: false, error: 'RouterSploit timed out' });
      }

      const vulns = this._parseOutput(stdout, target, port);
      logger.successColored('RouterSploit', `${target}:${port} — ${vulns.length} finding(s)`);

      return this._makeResult({ target, port, service, success: vulns.length > 0, vulnerabilities: vulns, rawOutput: stdout });

    } catch (err) {
      logger.alertColored('RouterSploit', `${target}:${port} — ${err.message}`);
      return this._makeResult({ target, port, service, error: err.message });
    } finally {
      try { import('fs').then(fs => fs.rmSync(tmpScript, { force: true })); } catch {}
    }
  }

  _parseOutput(stdout, target, port) {
    const vulns = [];
    const vulnRegex = /(?:\[!\]|\[+\]|\[√\])\s*(.*)/gi;
    let m;
    while ((m = vulnRegex.exec(stdout)) !== null) {
      vulns.push({ id: `rsf-${Date.now()}-${vulns.length}`, name: m[1].trim(), severity: 'high', port, service: target });
    }
    return vulns;
  }

  _findRsf() {
    for (const c of ['rsf.py', '/usr/bin/rsf.py', '/opt/routersploit/rsf.py']) {
      if (rsfBinaryExists(c)) return c;
    }
    return 'rsf.py';
  }
}

function rsfBinaryExists(p) {
  try { return true; } catch { return false; }
}

RouterSploitAdapter.validateOutput = (result) => {
  const missing = ['target', 'adapter'].filter(f => result[f] == null);
  if (missing.length) throw new TypeError(`RouterSploitAdapter missing fields: ${missing.join(', ')}`);
};

export default RouterSploitAdapter;
