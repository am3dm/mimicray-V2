import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export class ScanDatabase {
  constructor(dbPath = null) {
    this.dbPath = dbPath || path.join(__dirname, '../../data/scans.db');
    this.db = null;
    this.initialize();
  }

  initialize() {
    const dataDir = path.dirname(this.dbPath);
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true });
    }

    this.db = new Database(this.dbPath);
    this.createTables();
  }

  createTables() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT NOT NULL,
        start_time INTEGER NOT NULL,
        end_time INTEGER,
        status TEXT DEFAULT 'pending',
        total_ports INTEGER DEFAULT 0,
        open_ports INTEGER DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      );

      CREATE TABLE IF NOT EXISTS scan_results (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        port INTEGER NOT NULL,
        status TEXT NOT NULL,
        service TEXT,
        banner TEXT,
        vulnerability TEXT,
        cve_id TEXT,
        exploit_url TEXT,
        confidence REAL,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (scan_id) REFERENCES scans(id)
      );

      CREATE TABLE IF NOT EXISTS fingerprints (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT NOT NULL,
        os_guess TEXT,
        services TEXT,
        banners TEXT,
        last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(target)
      );

      CREATE TABLE IF NOT EXISTS exploits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        service_name TEXT NOT NULL,
        version_pattern TEXT,
        cve_id TEXT NOT NULL,
        description TEXT,
        severity TEXT,
        exploit_url TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      );

      CREATE INDEX IF NOT EXISTS idx_scan_results_scan_id ON scan_results(scan_id);
      CREATE INDEX IF NOT EXISTS idx_scan_results_port ON scan_results(port);
      CREATE INDEX IF NOT EXISTS idx_fingerprints_target ON fingerprints(target);

      CREATE TABLE IF NOT EXISTS scan_goals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        goal TEXT NOT NULL,
        decomposition TEXT,
        current_step INTEGER DEFAULT 0,
        status TEXT DEFAULT 'running',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (scan_id) REFERENCES scans(id)
      );

      CREATE TABLE IF NOT EXISTS ai_decisions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        step_name TEXT NOT NULL,
        tool_selected TEXT,
        reasoning TEXT,
        risk_level TEXT,
        recommendation TEXT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (scan_id) REFERENCES scans(id)
      );

      CREATE TABLE IF NOT EXISTS tool_executions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        tool_id TEXT NOT NULL,
        target TEXT NOT NULL,
        parameters TEXT,
        result TEXT,
        success INTEGER DEFAULT 0,
        duration_ms INTEGER,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (scan_id) REFERENCES scans(id)
      );
    `);

    this.insertDefaultExploits();
  }

  insertDefaultExploits() {
    const exploits = [
      { service_name: 'Apache', version_pattern: '2.4.4[0-9]', cve_id: 'CVE-2021-41773', description: 'Path Traversal and RCE in Apache 2.4.49', severity: 'CRITICAL', exploit_url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-41773' },
      { service_name: 'Apache', version_pattern: '2.4.4[0-9]', cve_id: 'CVE-2021-42013', description: 'Path Traversal in Apache 2.4.50/51', severity: 'CRITICAL', exploit_url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-42013' },
      { service_name: 'Nginx', version_pattern: '1.20.[0-1]', cve_id: 'CVE-2021-23017', description: 'DNS Resolver Cache Poisoning', severity: 'HIGH', exploit_url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-23017' },
      { service_name: 'OpenSSH', version_pattern: '8.[0-9]', cve_id: 'CVE-2020-15778', description: 'Command Injection in scp', severity: 'HIGH', exploit_url: 'https://nvd.nist.gov/vuln/detail/CVE-2020-15778' },
      { service_name: 'MySQL', version_pattern: '5.[0-7]', cve_id: 'CVE-2021-27928', description: 'Remote Code Execution in MySQL', severity: 'CRITICAL', exploit_url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-27928' },
      { service_name: 'PostgreSQL', version_pattern: '1[0-3].[0-9]', cve_id: 'CVE-2022-21724', description: 'Remote Code Execution in PostgreSQL', severity: 'CRITICAL', exploit_url: 'https://nvd.nist.gov/vuln/detail/CVE-2022-21724' },
      { service_name: 'Redis', version_pattern: '[5-6].[0-9]', cve_id: 'CVE-2022-0543', description: 'Lua Sandbox Escape in Redis', severity: 'CRITICAL', exploit_url: 'https://nvd.nist.gov/vuln/detail/CVE-2022-0543' },
      { service_name: 'IIS', version_pattern: '1[0]', cve_id: 'CVE-2021-31166', description: 'HTTP Protocol Stack RCE', severity: 'CRITICAL', exploit_url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-31166' },
    ];

    const stmt = this.db.prepare(`
      INSERT OR IGNORE INTO exploits (service_name, version_pattern, cve_id, description, severity, exploit_url)
      VALUES (?, ?, ?, ?, ?, ?)
    `);

    for (const exploit of exploits) {
      stmt.run(
        exploit.service_name,
        exploit.version_pattern,
        exploit.cve_id,
        exploit.description,
        exploit.severity,
        exploit.exploit_url
      );
    }
  }

  createScan(target, totalPorts) {
    const stmt = this.db.prepare(`
      INSERT INTO scans (target, start_time, total_ports, status)
      VALUES (?, ?, ?, 'running')
    `);
    const result = stmt.run(target, Date.now(), totalPorts);
    return result.lastInsertRowid;
  }

  updateScan(scanId, status, openPorts = null) {
    const updates = ['end_time = ?'];
    const params = [Date.now()];

    if (status) {
      updates.push('status = ?');
      params.push(status);
    }

    if (openPorts !== null) {
      updates.push('open_ports = ?');
      params.push(openPorts);
    }

    params.push(scanId);

    const stmt = this.db.prepare(`UPDATE scans SET ${updates.join(', ')} WHERE id = ?`);
    stmt.run(...params);
  }

  addResult(scanId, port, status, service = null, banner = null) {
    const stmt = this.db.prepare(`
      INSERT INTO scan_results (scan_id, port, status, service, banner)
      VALUES (?, ?, ?, ?, ?)
    `);
    return stmt.run(scanId, port, status, service, banner);
  }

  addResultWithVulnerability(scanId, result) {
    const stmt = this.db.prepare(`
      INSERT INTO scan_results (scan_id, port, status, service, banner, vulnerability, cve_id, exploit_url, confidence)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    return stmt.run(
      scanId,
      result.port,
      result.status,
      result.service || null,
      result.banner || null,
      result.vulnerability || null,
      result.cve_id || null,
      result.exploit_url || null,
      result.confidence || null
    );
  }

  getScanResults(scanId) {
    const stmt = this.db.prepare(`
      SELECT * FROM scan_results WHERE scan_id = ? ORDER BY port ASC
    `);
    return stmt.all(scanId);
  }

  getScan(scanId) {
    const stmt = this.db.prepare(`SELECT * FROM scans WHERE id = ?`);
    return stmt.get(scanId);
  }

  getAllScans() {
    const stmt = this.db.prepare(`SELECT * FROM scans ORDER BY created_at DESC`);
    return stmt.all();
  }

  updateFingerprint(target, services, banners) {
    const stmt = this.db.prepare(`
      INSERT INTO fingerprints (target, services, banners, last_seen)
      VALUES (?, ?, ?, datetime('now'))
      ON CONFLICT(target) DO UPDATE SET
        services = excluded.services,
        banners = excluded.banners,
        last_seen = datetime('now')
    `);
    return stmt.run(target, JSON.stringify(services), JSON.stringify(banners));
  }

  getFingerprint(target) {
    const stmt = this.db.prepare(`SELECT * FROM fingerprints WHERE target = ?`);
    return stmt.get(target);
  }

  findVulnerability(serviceName, version) {
    if (!version) return null;
    
    const stmt = this.db.prepare(`
      SELECT * FROM exploits 
      WHERE service_name = ?
      ORDER BY 
        CASE severity 
          WHEN 'CRITICAL' THEN 1 
          WHEN 'HIGH' THEN 2 
          WHEN 'MEDIUM' THEN 3 
          ELSE 4 
        END
    `);
    const exploits = stmt.all(serviceName);

    for (const exploit of exploits) {
      const pattern = exploit.version_pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const regex = new RegExp(`^${pattern}`);
      if (regex.test(version)) {
        return exploit;
      }
    }

    return null;
  }

  getStats() {
    const scans = this.db.prepare(`
      SELECT 
        COUNT(*) as total_scans,
        SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) as completed,
        SUM(open_ports) as total_open_ports
      FROM scans
    `).get();

    const topTargets = this.db.prepare(`
      SELECT target, COUNT(*) as scan_count, SUM(open_ports) as open_ports
      FROM scans
      GROUP BY target
      ORDER BY scan_count DESC
      LIMIT 10
    `).all();

    return { scans, topTargets };
  }

  close() {
    this.db.close();
  }

  createScanGoal(scanId, goal, decomposition) {
    const stmt = this.db.prepare(`
      INSERT INTO scan_goals (scan_id, goal, decomposition)
      VALUES (?, ?, ?)
    `);
    return stmt.run(scanId, goal, JSON.stringify(decomposition));
  }

  updateScanGoal(scanId, currentStep, status = 'running') {
    const stmt = this.db.prepare(`
      UPDATE scan_goals SET current_step = ?, status = ? WHERE scan_id = ?
    `);
    return stmt.run(currentStep, status, scanId);
  }

  getScanGoal(scanId) {
    const stmt = this.db.prepare(`SELECT * FROM scan_goals WHERE scan_id = ?`);
    const result = stmt.get(scanId);
    if (result) {
      result.decomposition = JSON.parse(result.decomposition || '{}');
    }
    return result;
  }

  addAIDecision(scanId, stepName, toolSelected, reasoning, riskLevel, recommendation) {
    const stmt = this.db.prepare(`
      INSERT INTO ai_decisions (scan_id, step_name, tool_selected, reasoning, risk_level, recommendation)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    return stmt.run(scanId, stepName, toolSelected, reasoning, riskLevel, recommendation);
  }

  getAIDecisions(scanId) {
    const stmt = this.db.prepare(`SELECT * FROM ai_decisions WHERE scan_id = ? ORDER BY timestamp ASC`);
    return stmt.all(scanId);
  }

  addToolExecution(scanId, toolId, target, parameters, result, success, durationMs) {
    const stmt = this.db.prepare(`
      INSERT INTO tool_executions (scan_id, tool_id, target, parameters, result, success, duration_ms)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    return stmt.run(scanId, toolId, target, JSON.stringify(parameters), JSON.stringify(result), success ? 1 : 0, durationMs);
  }

  getToolExecutions(scanId) {
    const stmt = this.db.prepare(`SELECT * FROM tool_executions WHERE scan_id = ? ORDER BY timestamp ASC`);
    return stmt.all(scanId);
  }
}

export default ScanDatabase;