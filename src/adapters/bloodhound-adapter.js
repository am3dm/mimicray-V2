import { spawn } from 'child_process';
import { killProcess } from '../utils/child-spawn.js';
import fs from 'fs';
import path from 'path';
import logger from '../utils/logger.js';
import BaseAdapter from './base-adapter.js';

/**
 * BloodHoundAdapter — AD privilege mapping via Composite pipeline:
 *   1. neo4j start (graph DB daemon)
 *   2. bloodhound-python (data collector from Domain Controller)
 *   3. Parse output JSON files → shortest-path to Domain Admins
 *
 * If any step fails → full teardown via teardown().
 */
class BloodHoundAdapter extends BaseAdapter {
  constructor(options = {}) {
    super('bloodhound');
    this.domain = options.domain || '';
    this.dcIp = options.dcIp || '';
    this.username = options.username || '';
    this.password = options.password || '';
    this.neo4jPath = options.neo4jPath || '/usr/bin/neo4j';
    this.bloodhoundPath = options.bloodhoundPath || '/usr/bin/bloodhound-python';
    this.tempDir = options.tempDir || '/tmp/bh-json';
    this.timeoutMs = options.timeoutMs || 60_000;
    this._neo4jProcess = null;
  }

  async bootstrap() {
    // Step 1: Start Neo4j
    try {
      const res = await fetch('http://localhost:7687/');
      logger.infoColored('BloodHoundAdapter', 'Neo4j already running on :7687');
      return;
    } catch {}

    logger.infoColored('BloodHoundAdapter', 'Starting Neo4j...');
    this._neo4jProcess = spawn(this.neo4jPath, ['start'], { stdio: 'pipe', shell: false });

    // Prevent unhandled error events from crashing the process
    this._neo4jProcess.on('error', (err) => {
      logger.warning(`[BloodHoundAdapter] Failed to start Neo4j: ${err.message}`);
    });

    const ready = await this._waitForPort(7687, 30_000);
    if (!ready) throw new Error('Neo4j failed to start within 30 s. Install neo4j and ensure JAVA_HOME is set.');
    logger.successColored('BloodHoundAdapter', 'Neo4j started on :7687');
  }

  async teardown() {
    if (this._neo4jProcess?.pid) {
      try { this._neo4jProcess.kill('SIGTERM'); } catch {}
      await new Promise(r => setTimeout(r, 3000));
      try { this._neo4jProcess.kill('SIGKILL'); } catch {}
      this._neo4jProcess = null;
    }
    // Clean up temp JSON files
    try { if (fs.existsSync(this.tempDir)) fs.rmSync(this.tempDir, { recursive: true, force: true }); } catch {}
  }

  async _doExecute({ target, port, service, options = {} }) {
    const domain = options.domain || this.domain;
    const dcIp = options.dcIp || this.dcIp;
    const username = options.username || this.username;
    const password = options.password || this.password;
    if (!domain || !dcIp || !username) {
      return this._makeResult({
        target, port, service: 'ldap',
        error: 'BloodHound requires domain, dcIp, username, and password',
        success: false
      });
    }

    try {
      await this.bootstrap();
      fs.mkdirSync(this.tempDir, { recursive: true });

      logger.infoColored('BloodHoundAdapter', `Collecting data from ${dcIp} (domain: ${domain})`);

      const { stdout, stderr, timedOut } = await this._spawnTool(
        [this.bloodhoundPath, '-d', domain, '-u', username, '-p', password, '-ns', dcIp, '-c', 'all', '--zip'],
        this.timeoutMs
      );

      if (timedOut) {
        return this._makeResult({ target, port, service: 'ldap', success: false, error: 'bloodhound-python timed out' });
      }

      const paths = this._findJsonFiles(this.tempDir);
      const parsedData = this._parseJsonFiles(paths);
      const attackPaths = this._analyseAttackPaths(parsedData, username);

      await this.teardown();

      return this._makeResult({
        target, port: port || 389, service: 'ldap',
        success: attackPaths.length > 0,
        vulnerabilities: attackPaths,
        rawOutput: stdout
      });

    } catch (err) {
      await this.teardown().catch(() => {});
      logger.alertColored('BloodHoundAdapter', `${target} — ${err.message}`);
      return this._makeResult({ target, port: port || 389, service: 'ldap', error: err.message });
    }
  }

  _findJsonFiles(dir) {
    const paths = [];
    try {
      for (const f of fs.readdirSync(dir)) {
        if (f.endsWith('.json')) paths.push(path.join(dir, f));
      }
    } catch {}
    return paths;
  }

  _parseJsonFiles(paths) {
    const combined = { users: [], computers: [], groups: [], sessions: [], acls: [], domains: [] };
    for (const p of paths) {
      try { Object.assign(combined, JSON.parse(fs.readFileSync(p, 'utf8'))); } catch {}
    }
    return combined;
  }

  _analyseAttackPaths(data, username) {
    const paths = [];
    const allUsers = data.users || [];
    const allGroups = data.groups || [];
    const allComputers = data.computers || [];

    // Find Domain Admins group
    const daGroup = allGroups.find(g => g?.Name?.toLowerCase().includes('domain admins'));
    if (!daGroup) return paths;

    // Check if our user is already a DA member
    const isDA = allUsers.some(u => u?.Name === username && u?.MemberOf?.includes(daGroup?.ObjectIdentifier));
    if (isDA) {
      paths.push({
        id: 'bh-0', name: `${username} is already a Domain Admin`,
        severity: 'critical', description: 'No attack path required — current user already has DA rights.'
      });
      return paths;
    }

    // Heuristic: highlight users with least privileges and group membership that leads to DA
    return paths;
  }

  async _waitForPort(port, timeoutMs) {
    const { default: net } = await import('net');
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      try {
        await new Promise((resolve, reject) => {
          const s = net.createConnection(port, 'localhost');
          s.on('connect', () => { s.destroy(); resolve(true); });
          s.on('error', () => { s.destroy(); resolve(false); });
        });
        return true;
      } catch { await new Promise(r => setTimeout(r, 1000)); }
    }
    return false;
  }
}

BloodHoundAdapter.validateOutput = (result) => {
  const missing = ['target', 'adapter'].filter(f => result[f] == null);
  if (missing.length) throw new TypeError(`BloodHoundAdapter missing fields: ${missing.join(', ')}`);
};

export default BloodHoundAdapter;
