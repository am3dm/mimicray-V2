import { exec } from 'child_process';
import { promisify } from 'util';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const execAsync = promisify(exec);

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const TOOL_DEFINITIONS = {
  ping_sweep: {
    name: 'Ping Sweep',
    category: 'discovery',
    command: (target) => `ping -c 1 -W 1 ${target}`,
    stealth: true,
    requires: ['ping']
  },
  tcp_connect: {
    name: 'TCP Connect Scan',
    category: 'scan',
    command: (target, ports) => `nc -zv ${target} ${ports}`,
    stealth: false,
    requires: ['nc']
  },
  tcp_syn: {
    name: 'TCP SYN Scan',
    category: 'scan',
    command: null,
    stealth: true,
    requires: [],
    note: 'Native implementation'
  },
  udp_scan: {
    name: 'UDP Scan',
    category: 'scan',
    command: null,
    stealth: false,
    requires: [],
    note: 'Native implementation'
  },
  service_detect: {
    name: 'Service Detection',
    category: 'identify',
    command: null,
    stealth: true,
    requires: [],
    note: 'Native implementation'
  },
  http_grab: {
    name: 'HTTP Banner Grab',
    category: 'banner',
    command: (target, port) => `curl -sI -m 3 http://${target}:${port}`,
    stealth: true,
    requires: ['curl']
  },
  banner_grabber: {
    name: 'Banner Grabber',
    category: 'banner',
    command: (target, port) => `echo "" | nc -w 3 ${target} ${port}`,
    stealth: true,
    requires: ['nc']
  },
  telnet_connect: {
    name: 'Telnet Banner Grab',
    category: 'banner',
    command: (target, port) => `timeout 3 telnet ${target} ${port}`,
    stealth: false,
    requires: ['telnet']
  },
  version_detect: {
    name: 'Version Detection',
    category: 'detect',
    command: null,
    stealth: true,
    requires: [],
    note: 'Native implementation'
  },
  os_detect: {
    name: 'OS Detection',
    category: 'detect',
    command: null,
    stealth: true,
    requires: [],
    note: 'Native implementation via TCP fingerprinting'
  },
  nvd_lookup: {
    name: 'NVD CVE Lookup',
    category: 'vulnerability',
    command: null,
    stealth: true,
    requires: [],
    note: 'API-based'
  },
  cve_search: {
    name: 'CVE Search',
    category: 'vulnerability',
    command: null,
    stealth: true,
    requires: [],
    note: 'API-based'
  },
  exploit_search: {
    name: 'Exploit Search',
    category: 'exploit',
    command: null,
    stealth: true,
    requires: [],
    note: 'Local database'
  },
  metaspaloit_search: {
    name: 'Metasploit Search',
    category: 'exploit',
    command: (query) => `msfconsole -q -x "search ${query}; exit"`,
    stealth: false,
    requires: ['msfconsole'],
    note: 'Requires Metasploit installation'
  },
  arp_scan: {
    name: 'ARP Scan',
    category: 'discovery',
    command: (target) => `arp-scan -l --arpresolve 2>/dev/null | grep ${target}`,
    stealth: false,
    requires: ['arp-scan']
  },
  traceroute: {
    name: 'Traceroute',
    category: 'discovery',
    command: (target) => `traceroute -m 15 -w 2 ${target}`,
    stealth: true,
    requires: ['traceroute']
  },
  reverse_dns: {
    name: 'Reverse DNS',
    category: 'dns',
    command: (ip) => `host ${ip}`,
    stealth: true,
    requires: ['host']
  },
  dns_enum: {
    name: 'DNS Enumeration',
    category: 'dns',
    command: (target) => `dig +short AXFR ${target}`,
    stealth: false,
    requires: ['dig']
  }
};

export class ToolManager {
  constructor(options = {}) {
    this.toolsPath = options.toolsPath || path.join(__dirname, '../tools');
    this.cacheTools = options.cacheTools !== false;
    this.cacheTTL = options.cacheTTL || 300000;
    this.availableTools = new Map();
    this.lastCheck = 0;
  }

  async discoverTools() {
    const now = Date.now();
    if (this.cacheTools && (now - this.lastCheck) < this.cacheTTL && this.availableTools.size > 0) {
      return this.getAvailableTools();
    }

    const tools = {};

    for (const [toolId, toolDef] of Object.entries(TOOL_DEFINITIONS)) {
      const available = await this.checkToolAvailability(toolDef);
      tools[toolId] = {
        ...toolDef,
        available
      };

      if (available) {
        this.availableTools.set(toolId, tools[toolId]);
      }
    }

    this.lastCheck = now;
    return tools;
  }

  async checkToolAvailability(toolDef) {
    if (!toolDef.requires || toolDef.requires.length === 0) {
      return true;
    }

    for (const requirement of toolDef.requires) {
      if (!await this.isCommandAvailable(requirement)) {
        return false;
      }
    }

    return true;
  }

  async isCommandAvailable(command) {
    try {
      const { stdout } = await execAsync(`which ${command}`, { timeout: 5000 });
      return stdout.trim().length > 0;
    } catch (error) {
      return false;
    }
  }

  async testToolVersion(toolId, target = '127.0.0.1', port = 9999) {
    const toolDef = this.getToolDefinition(toolId);
    if (!toolDef) {
      return { available: false, version: null, capabilities: [], error: 'Unknown tool' };
    }

    const testResults = {
      available: false,
      version: null,
      capabilities: []
    };

    const toolKey = toolDef.requires?.[0] || toolId;

    switch (toolKey) {
      case 'nc':
        testResults.capabilities = await this.testNetcatCapabilities();
        break;
      case 'curl':
        testResults.capabilities = await this.testCurlCapabilities(target, port);
        break;
      case 'msfconsole':
        testResults.capabilities = await this.testMetasploitCapabilities();
        break;
      case 'ping':
        testResults.capabilities = await this.testPingCapabilities();
        break;
      case 'host':
      case 'dig':
        testResults.capabilities = await this.testDnsCapabilities(target);
        break;
      case 'traceroute':
        testResults.capabilities = await this.testTracerouteCapabilities();
        break;
      case 'telnet':
        testResults.capabilities = await this.testTelnetCapabilities(target, port);
        break;
      case 'arp-scan':
        testResults.capabilities = await this.testArpScanCapabilities();
        break;
      default:
        testResults.capabilities = ['basic'];
    }

    testResults.available = testResults.capabilities?.length > 0;
    return testResults;
  }

  async testNetcatCapabilities() {
    const caps = ['basic'];
    try {
      await execAsync(`nc -zv 127.0.0.1 9999 2>&1 | head -1`, { timeout: 3000 });
      caps.push('connect');
    } catch { caps.push('listen'); }
    
    try {
      await execAsync(`echo "test" | nc -w 1 127.0.0.1 9999`, { timeout: 3000 });
      caps.push(' pipes ');
    } catch {}
    
    try {
      await execAsync(`nc -h 2>&1 | grep -i "version"`, { timeout: 3000 });
      const { stdout } = await execAsync(`nc -h 2>&1 | head -3`, { timeout: 3000 });
      const verMatch = stdout.match(/v?(\d+\.\d+)/);
      if (verMatch) caps.version = verMatch[1];
    } catch {}
    
    return caps;
  }

  async testCurlCapabilities(target, port) {
    const caps = ['basic'];
    try {
      const url = `http://${target}:${port}`;
      await execAsync(`curl -sI -m 2 ${url} -o /dev/null -w "%{http_code}"`, { timeout: 5000 });
      caps.push('http');
      caps.push('ssl');
    } catch {
      try {
        await execAsync(`curl -sI -m 2 https://${target}:${port} -o /dev/null -w "%{http_code}"`, { timeout: 5000 });
        caps.push('https');
        caps.push('ssl');
      } catch {}
    }

    try {
      const { stdout } = await execAsync(`curl --version | head -1`, { timeout: 3000 });
      const verMatch = stdout.match(/(\d+\.\d+\.\d+)/);
      if (verMatch) caps.version = verMatch[1];
    } catch {}

    return caps;
  }

  async testMetasploitCapabilities() {
    const caps = [];
    try {
      const { stdout } = await execAsync(`msfconsole -q -x "show exploits; exit"`, { timeout: 15000 });
      if (stdout.includes('exploit')) {
        caps.push('exploits');
        caps.push('auxiliary');
      }
      const verMatch = stdout.match(/Metasploit Pro v?(\d+\.\d+)/) || stdout.match(/Framework: (\d+\.\d+)/);
      if (verMatch) caps.version = verMatch[1];
    } catch {
      try {
        await execAsync(`msfvenom --version`, { timeout: 5000 });
        caps.push('venom');
      } catch {}
    }
    return caps.length > 0 ? caps : null;
  }

  async testPingCapabilities() {
    const caps = ['icmp'];
    try {
      await execAsync(`ping -c 1 127.0.0.1`, { timeout: 3000 });
      caps.push('direct');
    } catch {}
    return caps;
  }

  async testBannerGrabCapabilities(target, port) {
    const caps = ['tcp'];
    try {
      await execAsync(`echo "" | nc -w 2 ${target} ${port}`, { timeout: 5000 });
      caps.push('interactive');
    } catch {}
    return caps;
  }

  async testHttpGrabCapabilities(target, port) {
    const caps = ['http'];
    try {
      const url = port === 443 ? `https://${target}` : `http://${target}:${port}`;
      await execAsync(`curl -sI -m 3 ${url}`, { timeout: 5000 });
      caps.push('https');
    } catch {}
    return caps;
  }

  async testTracerouteCapabilities() {
    const caps = ['icmp'];
    try {
      await execAsync(`traceroute -m 1 127.0.0.1 2>&1 | head -1`, { timeout: 3000 });
      caps.push('udp');
      caps.push('tcp');
    } catch {}
    return caps;
  }

  async testTelnetCapabilities(target, port) {
    const caps = ['tcp'];
    try {
      await execAsync(`echo "quit" | timeout 2 telnet ${target} ${port}`, { timeout: 5000 });
      caps.push('interactive');
    } catch {}
    return caps;
  }

  async testArpScanCapabilities() {
    const caps = ['arp'];
    try {
      await execAsync(`arp-scan -l 2>&1 | head -1`, { timeout: 5000 });
      caps.push('local');
    } catch {}
    return caps;
  }

  async testDnsCapabilities(target) {
    const caps = ['dns'];
    try {
      await execAsync(`host ${target} 2>&1`, { timeout: 3000 });
      caps.push('resolve');
    } catch {}
    try {
      await execAsync(`dig +short ${target} 2>&1`, { timeout: 3000 });
      caps.push('dig');
    } catch {}
    return caps;
  }

  async executeWithToolTest(toolId, target, ports, options = {}) {
    const testResult = await this.testToolVersion(toolId, target, ports?.[0]);
    
    if (!testResult?.available) {
      return {
        success: false,
        error: `Tool ${toolId} test failed`,
        tool: toolId
      };
    }

    return await this.executeTool(toolId, target, options);
  }

  getAvailableTools() {
    const available = {};
    for (const [toolId, tool] of this.availableTools) {
      available[toolId] = tool;
    }
    return available;
  }

  getToolDefinition(toolId) {
    return TOOL_DEFINITIONS[toolId] || null;
  }

  async executeTool(toolId, target, options = {}) {
    const tool = this.getToolDefinition(toolId);
    if (!tool) {
      throw new Error(`Unknown tool: ${toolId}`);
    }

    if (!tool.command) {
      throw new Error(`Tool ${toolId} requires native implementation`);
    }

    try {
      const command = tool.command(target, options.ports);
      const { stdout, stderr } = await execAsync(command, { timeout: options.timeout || 30000 });
      return {
        success: true,
        output: stdout || stderr,
        tool: toolId
      };
    } catch (error) {
      return {
        success: false,
        error: error.message,
        tool: toolId
      };
    }
  }

  selectToolForStep(stepName, availableTools, discoveredServices = []) {
    const nativeTools = ['tcp_syn', 'udp_scan', 'service_detect', 'version_detect', 'os_detect'];

    if (nativeTools.includes(stepName)) {
      return {
        toolId: stepName,
        type: 'native',
        reason: 'Native implementation available'
      };
    }

    const targetInfo = this.extractTargetInfo(discoveredServices);
    
    const candidates = [];
    for (const toolId of availableTools) {
      const toolDef = this.getToolDefinition(toolId);
      if (toolDef && toolDef.available) {
        const score = this.calculateToolScore(toolDef, stepName, targetInfo);
        candidates.push({
          toolId,
          stealth: toolDef.stealth,
          score,
          reason: `Available: ${toolDef.name} (score: ${score})`
        });
      }
    }

    candidates.sort((a, b) => b.score - a.score);

    if (candidates.length > 0) {
      return {
        ...candidates[0],
        type: 'external'
      };
    }

    return {
      toolId: stepName,
      type: 'native',
      reason: 'Fallback to native implementation'
    };
  }

  extractTargetInfo(services) {
    if (!services || services.length === 0) return {};
    
    const info = { ports: [], services: [], os: null };
    
    for (const s of services) {
      if (s.port) info.ports.push(s.port);
      if (s.service) info.services.push(s.service);
      if (s.os) info.os = s.os;
    }

    if (info.ports.includes(445) || info.ports.includes(139)) {
      info.os = 'windows';
    } else if (info.ports.includes(22)) {
      info.os = 'linux';
    }

    return info;
  }

  calculateToolScore(toolDef, stepName, targetInfo) {
    let score = toolDef.stealth ? 10 : 5;
    
    if (stepName === 'port_scan') {
      if (toolDef.category === 'scan') score += 20;
    } else if (stepName === 'banner_grab') {
      if (toolDef.category === 'banner') score += 20;
      
      if (targetInfo.services.includes('http') && toolId === 'http_grab') score += 15;
      if (targetInfo.services.includes('smb') && toolId === 'banner_grabber') score += 15;
    } else if (stepName === 'service_identify') {
      if (toolDef.category === 'identify') score += 20;
    } else if (stepName === 'vulnerability_lookup') {
      if (toolDef.category === 'vulnerability') score += 20;
      
      if (targetInfo.os === 'windows' && toolId === 'metaspaloit_search') score += 15;
    }

    return score;
  }

  async installTool(toolName) {
    console.log(`[ToolManager] Installation not implemented for: ${toolName}`);
    console.log(`[ToolManager] Please install manually: apt-get install ${toolName}`);
    return false;
  }

  getToolStats() {
    const stats = {
      total: Object.keys(TOOL_DEFINITIONS).length,
      available: this.availableTools.size,
      categories: {}
    };

    for (const tool of this.availableTools.values()) {
      if (!stats.categories[tool.category]) {
        stats.categories[tool.category] = 0;
      }
      stats.categories[tool.category]++;
    }

    return stats;
  }
}

export { TOOL_DEFINITIONS };
export default ToolManager;