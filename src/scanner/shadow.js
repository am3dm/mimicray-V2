import { exec } from 'child_process';
import { promisify } from 'util';
import ScanDatabase from '../database/index.js';
import { ExploitSuggester } from '../utils/exploits.js';
import { ExploitEngine } from '../intelligence/exploit-engine.js';
import { MsfBridge } from '../intelligence/msf-bridge.js';
import { GoalEngine } from '../orchestrator/goal.js';
import { AIOrchestrator } from '../orchestrator/ai.js';
import ToolManager from '../tools/manager.js';
import { VersionMapper } from '../intelligence/version-mapper.js';
import logger from '../utils/logger.js';
import { getAdapterByStep } from '../adapters/registry/index.js';

const execAsync = promisify(exec);

/**
 * ShadowScanner v2.0 — Minimal orchestrator.
 *
 * Architecture:
 *   initialize() → discovers external tools only (no cluster/jitter state)
 *   scan()       → delegates every step to the registered adapter,
 *                  falling back to native implementations only where
 *                  no adapter exists (arp_scan, traceroute, reverse_dns, fingerprint_detect).
 */
class ShadowScanner {
  constructor(options = {}) {
    this.options = {
      workers: options.workers || 4,
      timeout: options.timeout || 30000,
      goal: options.goal || 'discover',
      goalDecomposition: options.goalDecomposition || null,
      ...options
    };

    this.db = null;
    this.exploitEngine = new ExploitEngine();
    this.msfBridge = new MsfBridge({ lhost: options.lhost || null });
    this.goalEngine = new GoalEngine();
    this.aiOrchestrator = new AIOrchestrator();
    this.toolManager = new ToolManager();
    this.availableTools = {};
    this.activeScan = null;
    this.currentStepIndex = 0;
    this.versionMapper = new VersionMapper();
  }

  async initialize() {
    logger.infoColored('Init', 'Noexis Mimicry v2.0');
    console.log('');
    logger.infoColored('Init', `Workers: ${this.options.workers}`);
    logger.infoColored('Init', `Goal: ${this.options.goal}`);
    console.log('');

    this.availableTools = await this.toolManager.discoverTools();
    const toolStats = this.toolManager.getToolStats();
    logger.infoColored('Tools', `Available: ${toolStats.available}/${toolStats.total}`);

    const aiStatus = this.aiOrchestrator.getStatus();
    logger.infoColored('AI', `Gemini: ${aiStatus.enabled ? 'enabled' : 'disabled'}`);
    if (!aiStatus.enabled) {
      logger.warningColored('AI', 'Set GEMINI_API_KEY in .env for AI-powered tool selection');
    }

    this.db = new ScanDatabase();
    logger.successColored('Init', 'Database initialized');

    if (this.options.goalDecomposition) {
      logger.infoColored('Goal', `Decomposition: ${this.options.goalDecomposition.totalSteps} steps`);
    }
  }

  async scan(target, ports, options = {}) {
    const portCount = typeof ports === 'string' ? ports.split(',').reduce((acc, p) => acc + (p.includes('-') ? parseInt(p.split('-')[1]) - parseInt(p.split('-')[0]) + 1 : 1), 0) : ports.length;

    this.activeScan = {
      target,
      startTime: Date.now(),
      portsScanned: 0,
      totalPorts: portCount,
      goal: options.goal || this.options.goal,
      stepResults: []
    };

    console.log('\n');
    logger.successColored('Scan', `Starting scan on ${target}`);
    logger.infoColored('Scan', `Target: ${target}`);
    logger.infoColored('Scan', `Goal: ${this.options.goal}`);
    logger.infoColored('Scan', `Ports: ${portCount}`);

    const scanId = this.db.createScan(target, portCount);
    logger.infoColored('Scan', `ID: ${scanId}`);

    if (options.goalDecomposition) {
      this.db.createScanGoal(scanId, options.goal, options.goalDecomposition);
      return await this.goalBasedScan(scanId, target, ports, options);
    }

    return await this.adapterLocalScan(scanId, target, ports, options);
  }

  // ─── Goal-based orchestration (all steps routed through adapter pipeline) ──
  async goalBasedScan(scanId, target, ports, options = {}) {
    const goalDecomposition = options.goalDecomposition || this.options.goalDecomposition;
    if (!goalDecomposition) return this.adapterLocalScan(scanId, target, ports, options);

    console.log('\n');
    logger.infoColored('Goal', `Starting goal-based orchestration — ${goalDecomposition.totalSteps} steps`);

    const stepResults = [];
    const openPorts = [];

    for (let stepIndex = 0; stepIndex < goalDecomposition.steps.length; stepIndex++) {
      const step = goalDecomposition.steps[stepIndex];
      this.currentStepIndex = stepIndex;

      console.log('\n');
      logger.successColored('Step', `${stepIndex + 1}/${goalDecomposition.steps.length} — ${step.name}`);

      // AI tool selection (informational)
      const aiDecision = await this.aiOrchestrator.selectTool(
        { target, openPorts, stepResults }, this.options.goal, step.name
      );
      this.db.addAIDecision(scanId, step.name, aiDecision.tool, aiDecision.reason, 'medium', JSON.stringify(aiDecision));
      console.log(`[AI] Tool: ${aiDecision.tool} (${aiDecision.reason})`);

      // Fail-Fast: no exploits before msf_execute
      if (step.name === 'msf_execute') {
        const exploitStep = stepResults.find(sr => sr.step === 'exploit_search');
        const hasExploits = exploitStep?.result?.some(r => r.totalFound > 0);
        if (!hasExploits) {
          console.log('\n[Goal] Aborting execution phase: no verified exploits found.\n');
          break;
        }
        console.log('[Goal] Verified exploits found, proceeding to execution phase');
      }

      const stepResult = await this.executeStep(step, target, ports, openPorts, scanId);
      stepResults.push({ step: step.name, result: stepResult });

      this.db.updateScanGoal(scanId, stepIndex + 1);

      // Track openPorts - extract from vulnerabilities (nmap returns port:0 with findings in vulnerabilities)
      if (step.name === 'nmap_scan') {
        for (const r of stepResult) {
          if (r.vulnerabilities?.length) {
            for (const v of r.vulnerabilities) {
              if (v.port > 0) openPorts.push({ port: v.port, service: v.service, host: v.host });
            }
          }
        }
      }
    }

    // False-Positive Protection
    const partialSteps = (stepResults) => {
      let invalid = [];
      for (const sr of stepResults) {
        if (Array.isArray(sr.result) && sr.result.length > 0 && Object.prototype.hasOwnProperty.call(sr.result[0], '_notImplemented')) invalid.push(sr.step);
        if (Array.isArray(sr.result) && sr.result.length === 0) invalid.push(sr.step);
      }
      return invalid.length;
    };
    const bad = partialSteps(stepResults);
    const finalStatus = bad > 0 ? 'partial' : 'completed';
    console.log(`\n[Goal] ${bad > 0 ? '⭐ Partial' : '✅'} execution: ${stepResults.length}/${goalDecomposition.totalSteps} steps done (${bad} not fully executed)`);
    this.db.updateScan(scanId, finalStatus, openPorts.length);

    return { scanId, results: openPorts, openPorts: openPorts.length, goalSteps: stepResults, status: finalStatus, missingSteps: bad };
  }

  // ─── Adapter pipeline: execute one step ────────────────────────────────
  async executeStep(step, target, ports, openPorts, scanId) {
    // 1. Try adapter pipeline first
    try {
      const adapter = getAdapterByStep(step.name, {
        db: this.db, scanId, target,
        lhost: this.msfBridge?.lhost,
        timeout: this.options.timeout
      });

      if (adapter) {
        logger.infoColored('Orchestrator',
          `[step→adapter] "${step.name}" → ${adapter.constructor.name}`);

        const HARD_TIMEOUT = this.options.goal === 'exploit' ? 300_000 : 180_000;

        // For web tools, prefer HTTP/HTTPS ports; otherwise use first available
        const webServices = ['http', 'https', 'web', 'www'];
        let effectivePort = openPorts[0]?.port || 0;
        let effectiveService = openPorts[0]?.service || null;

        if (['zap_scan', 'nuclei_scan', 'ffuf_scan', 'sqlmap_scan', 'commix_scan'].includes(step.name)) {
          const httpPort = openPorts.find(p => p.service && webServices.some(s => p.service.toLowerCase().includes(s)));
          if (httpPort) {
            effectivePort = httpPort.port;
            effectiveService = httpPort.service;
          }
        }

        return await this._withTimeout(
          adapter.execute({
            target,
            port: effectivePort,
            service: effectiveService,
            options: { openPorts, stepName: step.name, scanId, ports }
          }),
          HARD_TIMEOUT,
          adapter.constructor.name
        ).then(
          adapterResult => [adapterResult],
          err => {
            const isTimeout = err.message.includes('Timeout');
            logger.alertColored('Orchestrator',
              `[adapter] adapter ${isTimeout ? 'TIMEOUT' : 'FAILED'}: ${err.message}`);
            return [{
              target, port: openPorts[0]?.port || 0, success: false,
              error: err.message, timedOut: isTimeout,
            }];
          }
        );
      }
    } catch (err) {
      // adapter call threw synchronously — fall through to native
      logger.warningColored('Orchestrator', `[adapter] setup error: ${err.message}`);
    }

    // 2. Native fallback
    return this._nativeFallback(step, target, ports, openPorts, scanId);
  }

  // ─── Hard timeout wrapper ────────────────────────────────────────────────
  async _withTimeout(promise, ms, label) {
    let timeoutId;
    const timeoutPromise = new Promise((_, reject) => {
      timeoutId = setTimeout(() => reject(new Error(`[Timeout] ${label} exceeded ${(ms / 1000).toFixed(0)}s hard limit`)), ms);
    });
    try { return await Promise.race([promise, timeoutPromise]); }
    finally { clearTimeout(timeoutId); }
  }

  // ─── Native fallbacks (arp_scan, traceroute, reverse_dns, fingerprint_detect) ───
  async _nativeFallback(step, target, ports, openPorts, scanId) {
    switch (step.name) {
      case 'arp_scan': return this._execArpScan(target);
      case 'traceroute': return this._execTraceroute(target);
      case 'reverse_dns': return this._execReverseDNS(target);
      case 'fingerprint_detect': return this._execFingerprint(target, openPorts);
      case 'session_track': return this._execSessionTrack(target, openPorts);
      default:
        console.log(`[Step] No native implementation for: ${step.name}`);
        return [{ _notImplemented: true, step: step.name, note: 'No adapter or native implementation' }];
    }
  }

  async _execArpScan(target) {
    logger.infoColored('Native', `[arp_scan] ${target}`);
    for (const { cmd, name } of [
      { cmd: `ip neigh show ${target}`, name: 'ip_neigh' },
      { cmd: `arp -a ${target}`, name: 'arp -a' }
    ]) {
      try {
        const { stdout } = await execAsync(cmd, { timeout: 5000 });
        const macMatch = stdout.match(/([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})/);
        if (macMatch) return [{ target, step: 'arp_scan', tool: name, success: true, macAddress: macMatch[0], rawOutput: stdout.trim() }];
      } catch {}
    }
    return [{ target, step: 'arp_scan', success: false, reason: 'MAC not resolved', macAddress: null }];
  }

  async _execTraceroute(target) {
    logger.infoColored('Native', `[traceroute] ${target}`);
    for (const cmd of [`traceroute -q 1 -w 2 ${target}`, `tracepath ${target}`]) {
      try {
        const { stdout } = await execAsync(cmd, { timeout: 15000 });
        const lines = stdout.split('\n').filter(l => l.trim());
        if (lines.length > 1) return [{ target, step: 'traceroute', success: true, hops: lines.slice(1).map(l => l.match(/\d+\)\s+([\d.*]+(?:\s+ms)?)/i)?.[1] || l), rawOutput: stdout.trim() }];
      } catch {}
    }
    return [{ target, step: 'traceroute', success: false, reason: 'Traceroute failed', hops: [] }];
  }

  async _execReverseDNS(target) {
    logger.infoColored('Native', `[reverse_dns] ${target}`);
    for (const { cmd, name } of [
      { cmd: `dig +short -x ${target}`, name: 'dig' },
      { cmd: `host ${target}`, name: 'host' }
    ]) {
      try {
        const { stdout } = await execAsync(cmd, { timeout: 5000 });
        const hostname = stdout.trim();
        if (hostname && hostname !== target) return [{ target, step: 'reverse_dns', tool: name, success: true, hostname, rawOutput: stdout.trim() }];
      } catch {}
    }
    return [{ target, step: 'reverse_dns', success: true, hostname: null, reason: 'No PTR record' }];
  }

  async _execFingerprint(target, openPorts) {
    return openPorts.map(p => ({ target, port: p.port, service: p.service, os: null, confidence: 0 }));
  }

  async _execSessionTrack(target, openPorts) {
    const history = this.msfBridge.getExecutionHistory();
    logger.infoColored('MsfBridge', `Tracked sessions: ${history.length}`);
    return history.map((s, i) => ({ step: 'session_track', target: s.target, success: s.success, sessionId: s.sessionId, forensicLog: s.forensicLog, index: i }));
  }

  // ─── Local scan: NmapAdapter-driven ──────────────────────────────────────
  async adapterLocalScan(scanId, target, ports, options) {
    logger.infoColored('Scan', 'Running adapter-based pipeline');
    let openCount = 0;

    // NmapAdapter handles port discovery + version detection in one call
    try {
      const { default: NmapAdapter } = await import('../adapters/nmap-adapter.js');
      const nmap = new NmapAdapter();
      const result = await nmap.execute({
        target,
        port: 0,
        service: 'network-discovery',
        options: { ports, scanType: '-sS', timeoutMs: this.options.timeout }
      });
      openCount = (result.vulnerabilities || []).length;
    } catch (err) {
      logger.warningColored('Scan', `NmapAdapter error: ${err.message}`);
    }

    this.db.updateScan(scanId, 'completed', openCount);
    logger.infoColored('Scan', `Completed. Open ports: ${openCount}`);

    return { scanId, results: [], openPorts: openCount };
  }

  guessService(port) {
    return { 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'http',
      110: 'pop3', 135: 'msrpc', 139: 'netbios-ssn', 143: 'imap', 443: 'https',
      445: 'microsoft-ds', 3306: 'mysql', 3389: 'rdp', 5432: 'postgresql',
      5900: 'vnc', 8080: 'http-proxy' }[port] || 'unknown';
  }

  extractVersion(banner) {
    if (!banner) return null;
    return banner.match(/(\d+\.\d+\.\d+)/)?.[1] || null;
  }

  splitPortsIntoRanges(ports, numWorkers) {
    const chunkSize = Math.ceil(ports.length / numWorkers);
    const ranges = [];
    for (let i = 0; i < ports.length; i += chunkSize) {
      ranges.push({ start: ports[i], end: ports[Math.min(i + chunkSize - 1, ports.length - 1)] });
    }
    return ranges;
  }

  processResult(scanId, result) { if (result.success) { /* logged */ } }

  updateFingerprint(target, services, banners) {
    this.db.updateFingerprint(target, services, banners);
  }

  getStats() { return this.db.getStats(); }

  close() {
    if (this.db) this.db.close();
  }
}

export default ShadowScanner;

export async function quickScan(target, ports = null) {
  const scanner = new ShadowScanner({ goal: 'discover' });
  await scanner.initialize();
  const scanPorts = ports || "21,22,23,25,53,80,110,135,139,143,443,445,3306,3389,5432,5900,8080,8443";
  const result = await scanner.scan(target, scanPorts);
  scanner.close();
  return result;
}
