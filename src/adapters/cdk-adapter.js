import { spawn } from 'child_process';
import { killProcess } from '../utils/child-spawn.js';
import logger from '../utils/logger.js';
import BaseAdapter from './base-adapter.js';

/**
 * CDKAdapter — Docker container security assessment via CDK (Container Security Kit).
 * Supports: docker.sock security review, privileged container detection, cgroup assessment.
 */
class CDKAdapter extends BaseAdapter {
  constructor(options = {}) {
    super('cdk');
    this.cdkPath = options.cdkPath || this._findCdk();
    this.timeoutMs = options.timeoutMs || 60_000;
  }

  async _doExecute({ target, port, service, options = {} }) {
    const command = options.command || 'evaluate';

    if (command === 'evaluate') {
      // Check environment
      const args = ['evaluate'];
      logger.infoColored('CDKAdapter', 'Evaluating container escape environment');

      try {
        const { stdout, timedOut } = await this._spawnTool([this.cdkPath, ...args], this.timeoutMs);

        if (timedOut) {
          return this._makeResult({ target, port: 2376, service: 'docker', success: false, error: 'CDK timed out' });
        }

        return this._makeResult({
          target, port: 2376, service: 'docker',
          success: true,
          rawOutput: stdout,
          vulnerabilities: [{
            id: 'cdk-eval', name: 'CDK environment evaluated',
            severity: 'info', description: stdout.replace(/\n/g, ' ').substring(0, 500)
          }]
        });
      } catch (err) {
        return this._makeResult({ target, port: 2376, service: 'docker', error: err.message });
      }
    }

    // Run specific exploit
    logger.infoColored('CDKAdapter', `Running: ${command}`);
    try {
      const { stdout, timedOut } = await this._spawnTool([this.cdkPath, 'run', command], this.timeoutMs);
      if (timedOut) {
        return this._makeResult({ target, port: 2376, service: 'docker', success: false, error: 'CDK exploit timed out' });
      }
      return this._makeResult({ target, port: 2376, service: 'docker', success: true, rawOutput: stdout });
    } catch (err) {
      return this._makeResult({ target, port: 2376, service: 'docker', error: err.message });
    }
  }

  _findCdk() {
    for (const c of ['cdk', '/usr/local/bin/cdk', '/usr/bin/cdk']) {
      if (binaryExists(c)) return c;
    }
    return 'cdk';
  }
}

function binaryExists(p) {
  try {
    const { execSync } = require('child_process');
    execSync(`which "${p}" 2>/dev/null`, { stdio: 'ignore' });
    return true;
  } catch { return false; }
}
CDKAdapter.validateOutput = (result) => {
  const missing = ['target', 'adapter'].filter(f => result[f] == null);
  if (missing.length) throw new TypeError(`CDKAdapter missing fields: ${missing.join(', ')}`);
};
export default CDKAdapter;
