import axios from 'axios';
import dotenv from 'dotenv';
import logger from '../utils/logger.js';

dotenv.config();

import { VersionMapper } from '../intelligence/version-mapper.js';
import { ExploitEngine } from '../intelligence/exploit-engine.js';

const TOOL_CAPABILITY_MAP = {
  nmap_discovery:  ['nmap'],
  nmap_scan:       ['nmap'],
  exploit_search:  ['exploit'],
  nuclei_scan:     ['nuclei'],
  zap_scan:        ['zap'],
  ffuf_scan:       ['ffuf'],
  sqlmap_scan:     ['sqlmap'],
  commix_scan:     ['commix'],
  routersploit_scan: ['routersploit'],
  searchsploit_lookup: ['searchsploit'],
  hydra_brute:     ['hydra'],
  bloodhound_map:  ['bloodhound'],
  responder_poison: ['responder'],
  netexec_move:    ['netexec'],
  cdk_breakout:    ['cdk'],
  pacu_enum:       ['pacu'],
  port_scan:       ['nmap'],
  service_identify: ['nmap'],
  scan_scan:       ['nmap'],
  msf_execute:     ['msf_bridge_execute'],
  session_track:   ['msf_bridge_track']
};

const STEP_CATEGORY_MAP = {
  nmap_discovery:  'reconnaissance',
  nmap_scan:       'reconnaissance',
  exploit_search:  'info',
  nuclei_scan:     'web',
  zap_scan:        'web',
  ffuf_scan:       'web',
  sqlmap_scan:     'web',
  commix_scan:     'web',
  routersploit_scan: 'infrastructure',
  searchsploit_lookup: 'reconnaissance',
  hydra_brute:     'remote_access',
  bloodhound_map:  'active_directory',
  responder_poison: 'active_directory',
  netexec_move:    'active_directory',
  cdk_breakout:    'cloud_containers',
  pacu_enum:       'cloud_containers',
  msf_execute:     'exploitation',
  session_track:   'forensics',
  port_scan:       'network',
  service_identify: 'network',
  scan_scan:       'network'
};

export class AIOrchestrator {
  constructor(options = {}) {
    this.apiKey = options.apiKey || process.env.GEMINI_API_KEY;
    this.model = options.model || 'gemini-3.1-flash';
    this.baseUrl = options.baseUrl || 'https://generativelanguage.googleapis.com/v1beta';
    this.enabled = !!this.apiKey;
    this.cache = new Map();
    this.cacheTTL = options.cacheTTL || 300000;
    this.versionMapper = new VersionMapper();
    this.exploitEngine = new ExploitEngine(options.exploitEngineOptions || {});
  }

  async analyzeGoal(goal, target, portResults) {
    if (!this.enabled) {
      return this.getDefaultAnalysis(goal);
    }

    const cacheKey = `${goal}-${target}-${JSON.stringify(portResults)}`;
    if (this.cache.has(cacheKey)) {
      const cached = this.cache.get(cacheKey);
      if (Date.now() - cached.timestamp < this.cacheTTL) {
        return cached.data;
      }
    }

    try {
      const prompt = this.buildGoalAnalysisPrompt(goal, target, portResults);
      const response = await this.callGemini(prompt);
      const analysis = this.parseGoalAnalysis(response);

      this.cache.set(cacheKey, { data: analysis, timestamp: Date.now() });
      return analysis;
    } catch (error) {
      console.error('[AI] Goal analysis failed:', error.message);
      return this.getDefaultAnalysis(goal);
    }
  }

  buildGoalAnalysisPrompt(goal, target, portResults) {
    const openPorts = portResults.filter(p => p.status === 'open');
    const services = openPorts.map(p => `${p.port}:${p.service}`).join(', ');

    return `You are the AI orchestrator for Noexis Mimicry. Select the exact tool needed for the current step.

CRITICAL RULES OF ENGAGEMENT:
1. PROTOCOL ENFORCEMENT: If target port is 21 (FTP), 22 (SSH), 23 (Telnet), 25 (SMTP), 80 (HTTP), 443 (HTTPS), 445 (SMB), 3306 (MySQL), 5432 (PostgreSQL), or 3389 (RDP), you MUST select 'tcp_syn' or 'tcp_connect'. NEVER select 'udp_scan' for these ports - they are TCP-only services.
2. EXPLOIT PHASE: If the step is 'msf_execute', select 'msf_bridge_execute'. If the step is 'session_track', select 'msf_bridge_track'.
3. CAPABILITY MAPPING: Only select tools that belong to the current step's category in TOOL_CAPABILITY_MAP.

Target: ${target}
Goal: ${goal}
Discovered Services: ${services || 'None yet'}

Analyze and provide:
1. Recommended next scan phase
2. Priority ports to check
3. Suggested tools/methods (must be from TOOL_CAPABILITY_MAP for current step)
4. Risk assessment

Respond in JSON format:
{
  "nextPhase": "string",
  "priorityPorts": [number],
  "tools": ["string"],
  "risk": "low|medium|high|critical",
  "reasoning": "string"
}`;
  }

  async callGemini(prompt) {
    const url = `${this.baseUrl}/models/${this.model}:generateContent?key=${this.apiKey}`;
    
    const response = await axios.post(url, {
      contents: [{
        parts: [{ text: prompt }]
      }],
      generationConfig: {
        temperature: 0.7,
        maxOutputTokens: 1024
      }
    }, {
      headers: { 'Content-Type': 'application/json' }
    });

    return response.data.candidates[0].content.parts[0].text;
  }

  parseGoalAnalysis(response) {
    try {
      const jsonMatch = response.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        return JSON.parse(jsonMatch[0]);
      }
    } catch (error) {
      console.error('[AI] Failed to parse response');
    }

    return this.getDefaultAnalysis('discover');
  }

  getDefaultAnalysis(goal) {
    const defaults = {
      discover: {
        nextPhase: 'port_scan',
        priorityPorts: [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 5432, 5900, 8080],
        tools: ['tcp_connect', 'service_detect'],
        risk: 'low',
        reasoning: 'Standard port discovery (reliability mode)'
      },
      vulnerability: {
        nextPhase: 'vulnerability_lookup',
        priorityPorts: [],
        tools: ['nvd_lookup', 'cve_search'],
        risk: 'medium',
        reasoning: 'Vulnerability assessment phase'
      },
      network_map: {
        nextPhase: 'host_discovery',
        priorityPorts: [],
        tools: ['ping_sweep', 'arp_scan'],
        risk: 'low',
        reasoning: 'Network mapping phase'
      },
      fingerprint: {
        nextPhase: 'service_identify',
        priorityPorts: [],
        tools: ['banner_grabber', 'version_detect'],
        risk: 'medium',
        reasoning: 'Service fingerprinting phase'
      },
      research: {
        nextPhase: 'cve_lookup',
        priorityPorts: [],
        tools: ['nvd_lookup', 'cve_search', 'exploit_search'],
        risk: 'high',
        reasoning: 'Vulnerability research phase'
      },
      full: {
        nextPhase: 'port_scan',
        priorityPorts: [21, 22, 80, 443, 3306, 5432, 8080],
        tools: ['tcp_connect', 'service_detect', 'banner_grabber'],
        risk: 'medium',
        reasoning: 'Full scan mode (reliability mode)'
      }
    };

    return defaults[goal] || defaults.discover;
  }

  async recommendExploit(serviceInfo) {
    if (!this.enabled) {
      return this.getDefaultExploitRecommendation(serviceInfo);
    }

    try {
      const prompt = this.buildExploitRecommendationPrompt(serviceInfo);
      const response = await this.callGemini(prompt);
      return this.parseExploitRecommendation(response, serviceInfo);
    } catch (error) {
      console.error('[AI] Exploit recommendation failed:', error.message);
      return this.getDefaultExploitRecommendation(serviceInfo);
    }
  }

  buildExploitRecommendationPrompt(serviceInfo) {
    return `Given this service information:
- Service: ${serviceInfo.service}
- Version: ${serviceInfo.version || 'unknown'}
- Port: ${serviceInfo.port}
- Banner: ${serviceInfo.banner || 'none'}

Provide exploit recommendations in JSON:
{
  "exploits": [
    {
      "name": "string",
      "cve": "string",
      "severity": "critical|high|medium|low",
      "description": "string",
      "confidence": 0-100
    }
  ],
  "mitigation": "string"
}`;
  }

  parseExploitRecommendation(response, serviceInfo) {
    try {
      const jsonMatch = response.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        return JSON.parse(jsonMatch[0]);
      }
    } catch (error) {
      console.error('[AI] Failed to parse exploit recommendation');
    }

    return this.getDefaultExploitRecommendation(serviceInfo);
  }

  getDefaultExploitRecommendation(serviceInfo) {
    return {
      exploits: [],
      mitigation: 'No specific exploits found. Keep services updated.',
      note: 'Enable AI for detailed recommendations'
    };
  }

  async searchExploits(service, version = null, targetInfo = {}) {
    try {
      const exploits = await this.exploitEngine.searchExploits(service, version, targetInfo);
      const summary = this.exploitEngine.getExploitSummary(exploits);
      
      return {
        exploits,
        summary,
        targetInfo,
        timestamp: new Date().toISOString()
      };
    } catch (error) {
      console.error('[AIOrchestrator] Exploit search failed:', error.message);
      return {
        exploits: [],
        error: error.message,
        targetInfo,
        timestamp: new Date().toISOString()
      };
    }
  }

  async fetchPoCForExploit(exploitUrl, targetInfo = {}) {
    try {
      const pocData = await this.exploitEngine.fetchPoC(exploitUrl, targetInfo);
      return pocData;
    } catch (error) {
      console.error('[AIOrchestrator] PoC fetch failed:', error.message);
      return { url: exploitUrl, fetched: false, error: error.message };
    }
  }

  getTraceLogs() {
    return this.exploitEngine.getTraceLogs();
  }

  getExploitCacheStats() {
    return this.exploitEngine.getCacheStats();
  }

  static SERVICE_TO_MSF_MODULE = {
    smb: [
      { module: 'exploit/windows/smb/ms17_010_eternalblue', port: 445, cve: 'CVE-2017-0143', severity: 'critical' },
      { module: 'exploit/windows/smb/ms17_010_eternalblue_win', port: 445, cve: 'CVE-2017-0143', severity: 'critical' },
      { module: 'exploit/windows/smb/ms17_010_psexec', port: 445, cve: 'CVE-2017-0144', severity: 'critical' },
      { module: 'exploit/windows/smb/smb_double_pulsar_backdoor', port: 445, cve: 'CVE-2017-0144', severity: 'critical' }
    ],
    'microsoft-ds': [
      { module: 'exploit/windows/smb/ms17_010_eternalblue', port: 445, cve: 'CVE-2017-0143', severity: 'critical' }
    ],
    http: [
      { module: 'exploit/multi/http/*', port: 80, category: 'http' },
      { module: 'exploit/windows/http/*', port: 80, category: 'http' },
      { module: 'exploit/linux/http/*', port: 80, category: 'http' }
    ],
    https: [
      { module: 'exploit/multi/http/*', port: 443, category: 'https' },
      { module: 'exploit/windows/http/*', port: 443, category: 'https' }
    ],
    'http-proxy': [
      { module: 'exploit/multi/http/*', port: 8080, category: 'proxy' }
    ],
    ssh: [
      { module: 'exploit/unix/ssh/*', port: 22, category: 'ssh' },
      { module: 'exploit/linux/ssh/*', port: 22, category: 'ssh' }
    ],
    ftp: [
      { module: 'exploit/unix/ftp/*', port: 21, category: 'ftp' },
      { module: 'exploit/windows/ftp/*', port: 21, category: 'ftp' }
    ],
    telnet: [
      { module: 'exploit/unix/telnet/*', port: 23, category: 'telnet' }
    ],
    mysql: [
      { module: 'exploit/windows/mysql/*', port: 3306, category: 'mysql' },
      { module: 'exploit/linux/mysql/*', port: 3306, category: 'mysql' }
    ],
    postgresql: [
      { module: 'exploit/linux/postgres/*', port: 5432, category: 'postgres' }
    ],
    vnc: [
      { module: 'exploit/unix/vnc/*', port: 5900, category: 'vnc' },
      { module: 'exploit/windows/vnc/*', port: 5900, category: 'vnc' }
    ],
    rdp: [
      { module: 'exploit/windows/rdp/cve_2019_0708_bluekeep', port: 3389, cve: 'CVE-2019-0708', severity: 'critical' },
      { module: 'exploit/windows/rdp/*', port: 3389, category: 'rdp' }
    ],
    msrpc: [
      { module: 'exploit/windows/dcerpc/*', port: 135, category: 'rpc' }
    ],
    netbios: [
      { module: 'exploit/windows/smb/lm_authing_wrong', port: 139, category: 'netbios' }
    ],
    dns: [
      { module: 'exploit/multi/dns/*', port: 53, category: 'dns' }
    ],
    smtp: [
      { module: 'exploit/unix/smtp/*', port: 25, category: 'smtp' }
    ]
  };

  static OS_FINGERPRINT_RULES = {
    windows: {
      ports: [135, 139, 445, 3389],
      keywords: ['windows', 'microsoft', 'smb', 'rdp', 'msrpc']
    },
    linux: {
      ports: [22, 21, 80, 443],
      keywords: ['linux', 'ubuntu', 'debian', 'centos', 'ssh']
    },
    cisco: {
      ports: [23, 80, 443],
      keywords: ['cisco', 'ios', 'catalyst']
    }
  };

  async analyzeBannerAndRecommendExploit(bannerResults, osType = null) {
    if (!bannerResults || bannerResults.length === 0) {
      return this.getDefaultExploitRecommendation({});
    }

    const recommendations = {
      exploits: [],
      mitigation: '',
      modules: [],
      os: osType || this.detectOS(bannerResults)
    };

    const servicesToScan = new Set();
    
    for (const result of bannerResults) {
      if (result.service) servicesToScan.add(result.service.toLowerCase());
      if (result.banner) {
        const keywords = result.banner.toLowerCase().split(' ');
        for (const kw of AIOrchestrator.OS_FINGERPRINT_RULES.windows.keywords) {
          if (keywords.includes(kw)) recommendations.os = 'windows';
        }
        for (const kw of AIOrchestrator.OS_FINGERPRINT_RULES.linux.keywords) {
          if (keywords.includes(kw)) recommendations.os = 'linux';
        }
      }
    }

    if (osType) recommendations.os = osType;

    for (const service of servicesToScan) {
      let version = null;
      const bannerResult = bannerResults.find(r => r.service?.toLowerCase() === service);
      if (bannerResult?.banner) {
        version = this.versionMapper.extractVersion(bannerResult.banner, service)?.version;
      }

      const versionModule = this.versionMapper.findVersionSpecificModule(service, version);
      if (versionModule) {
        recommendations.modules.push({
          module: versionModule.module,
          port: versionModule.port || bannerResult?.port,
          cve: versionModule.cve,
          severity: versionModule.severity || 'medium',
          matchedVersion: version
        });
      }

      const msfModules = AIOrchestrator.SERVICE_TO_MSF_MODULE[service];
      if (msfModules) {
        for (const mod of msfModules) {
          recommendations.modules.push({
            module: mod.module,
            port: mod.port,
            cve: mod.cve,
            severity: mod.severity || 'medium'
          });
        }
      }
    }

    recommendations.modules.sort((a, b) => {
      const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
      return (severityOrder[a.severity] || 2) - (severityOrder[b.severity] || 2);
    });

    if (this.enabled && recommendations.modules.length > 0) {
      try {
        const aiRecs = await this.callGemini(
          this.buildExploitPrompt(bannerResults, recommendations.os)
        );
        const parsed = this.parseExploitRecommendation(aiRecs, {});
        if (parsed?.exploits) {
          recommendations.exploits = parsed.exploits;
        }
        if (parsed?.mitigation) {
          recommendations.mitigation = parsed.mitigation;
        }
      } catch (error) {
        console.error('[AI] Exploit recommendation failed:', error.message);
      }
    }

    if (!recommendations.mitigation) {
      recommendations.mitigation = this.generateMitigation(recommendations.modules);
    }

    return recommendations;
  }

  detectOS(bannerResults) {
    const detectedOs = { windows: 0, linux: 0, cisco: 0 };
    
    for (const result of bannerResults) {
      const port = result.port;
      const banner = result.banner?.toLowerCase() || '';
      
      for (const [os, rule] of Object.entries(AIOrchestrator.OS_FINGERPRINT_RULES)) {
        for (const p of rule.ports) {
          if (port === p) detectedOs[os] += 1;
        }
        for (const kw of rule.keywords) {
          if (banner.includes(kw)) detectedOs[os] += 2;
        }
      }
    }

    let maxOs = 'unknown';
    let maxScore = 0;
    for (const [os, score] of Object.entries(detectedOs)) {
      if (score > maxScore) {
        maxScore = score;
        maxOs = os;
      }
    }

    return maxOs;
  }

  buildExploitPrompt(bannerResults, osType) {
    const services = bannerResults
      .map(r => `${r.port}:${r.service}${r.banner ? ' - ' + r.banner : ''}`)
      .join('; ');

    return `Given this banner grab results: ${services}
Detected OS: ${osType}

Analyze and recommend specific exploits. Return JSON:
{
  "exploits": [{"name": "string", "cve": "string", "severity": "critical|high|medium|low", "description": "string"}],
  "mitigation": "string"
}`;
  }

  generateMitigation(modules) {
    const severities = modules.map(m => m.severity);
    if (severities.includes('critical')) {
      return 'CRITICAL: Apply security patches immediately. Consider network isolation.';
    } else if (severities.includes('high')) {
      return 'HIGH: Update affected services to latest versions.';
    }
    return 'Keep services updated and monitor CVE feeds.';
  }

  async selectBestMetasploitModule(serviceInfo, portResults) {
    const recommendations = await this.analyzeBannerAndRecommendExploit(portResults, serviceInfo.os);
    
    if (recommendations.modules.length > 0) {
      return {
        module: recommendations.modules[0].module,
        port: recommendations.modules[0].port,
        reason: `Best match for ${serviceInfo.os} + ${serviceInfo.service}`
      };
    }

    return {
      module: null,
      reason: 'No specific Metasploit module found'
    };
  }

async selectNextTool(targetState, goal = 'vulnerability') {
    if (!this.enabled) {
      return this.getDefaultNextTool(targetState, goal);
    }

    const portResults = targetState.openPorts || [];
    const servicesJson = portResults.map(p => ({ port: p.port, service: p.service, status: p.status })).slice(0, 10);

    try {
      const prompt = `You are Noexis Mimicry AI Orchestrator. Analyze discovered services and select the NEXT step to execute.

DISCOVERED SERVICES:
${JSON.stringify(servicesJson, null, 2)}

GOAL: ${goal}

CRITICAL RULES:
1. ONLY select tool names from this exact list: nmap, nuclei, zap, ffuf, sqlmap, commix, searchsploit, exploit, msf_execute, hydra
2. For HTTP/HTTPS ports (80, 443, 8080, 8443), prefer: zap, nuclei, sqlmap, commix
3. For database ports (3306, 5432), prefer: sqlmap
4. For FTP (21), prefer: searchsploit
5. For SMB/445, prefer: msf_execute with exploit/windows/smb/*
6. For SSH (22), prefer: hydra or exploit

Return ONLY valid JSON:
{
  "next_tool": "tool_name",
  "reason": "technical justification based on open ports/services",
  "parameters": { "port": number, "service": string }
}`;

      const response = await this.callGemini(prompt);
      const parsed = this.parseNextToolResponse(response, targetState);

      return parsed;
    } catch (error) {
      logger.warning(`[AI] Next tool selection failed: ${error.message}`);
      return this.getDefaultNextTool(targetState, goal);
    }
  }

  parseNextToolResponse(response, targetState) {
    try {
      const jsonMatch = response.match(/\{[\s\S]*\}/);
      if (!jsonMatch) throw new Error('No JSON found');

      const parsed = JSON.parse(jsonMatch[0]);

      // Validate tool exists
      const validTools = ['nmap', 'nuclei', 'zap', 'ffuf', 'sqlmap', 'commix', 'searchsploit', 'exploit', 'msf_execute', 'hydra'];
      if (!validTools.includes(parsed.next_tool)) {
        throw new Error(`Invalid tool: ${parsed.next_tool}`);
      }

      // Validate parameters
      if (!parsed.parameters?.port || typeof parsed.parameters.port !== 'number') {
        // Auto-select first HTTP port if tool requires it
        const httpPort = targetState.openPorts?.find(p => p.service?.match(/http|https/i));
        if (httpPort) parsed.parameters = { port: httpPort.port, service: httpPort.service };
        else if (targetState.openPorts?.length > 0) {
          parsed.parameters = { port: targetState.openPorts[0].port, service: targetState.openPorts[0].service };
        }
      }

      const TOOL_TO_STEP_MAP = {
        nmap: 'nmap_scan',
        nuclei: 'nuclei_scan',
        zap: 'zap_scan',
        ffuf: 'ffuf_scan',
        sqlmap: 'sqlmap_scan',
        commix: 'commix_scan',
        searchsploit: 'searchsploit_lookup',
        exploit: 'exploit_search',
        msf_execute: 'msf_execute',
        hydra: 'hydra_brute'
      };

      return {
        tool: parsed.next_tool,
        step: TOOL_TO_STEP_MAP[parsed.next_tool] || null,
        reason: parsed.reason || 'AI selected based on discovered services',
        parameters: parsed.parameters || {}
      };
    } catch (error) {
      logger.warning(`[AI] Parse error: ${error.message}`);
      return this.getDefaultNextToolFallback(targetState);
    }
  }

  getDefaultNextToolFallback(targetState) {
    const openPorts = targetState.openPorts || [];
    if (openPorts.length > 0) {
      return {
        tool: 'searchsploit',
        step: 'searchsploit_lookup',
        reason: 'Fallback: Parse error, using default tool',
        parameters: { port: openPorts[0].port, service: openPorts[0].service }
      };
    }
    return {
      tool: 'nmap',
      step: 'nmap_scan',
      reason: 'Fallback: No ports, need discovery',
      parameters: { port: 0, service: null }
    };
  }

  getDefaultNextTool(targetState, goal) {
    const openPorts = targetState.openPorts || [];
    const httpPort = openPorts.find(p => p.service?.match(/http/i));

    const TOOL_TO_STEP_MAP = {
      nmap: 'nmap_scan',
      nuclei: 'nuclei_scan',
      zap: 'zap_scan',
      ffuf: 'ffuf_scan',
      sqlmap: 'sqlmap_scan',
      commix: 'commix_scan',
      searchsploit: 'searchsploit_lookup',
      exploit: 'exploit_search',
      msf_execute: 'msf_execute',
      hydra: 'hydra_brute'
    };

    if (goal === 'vulnerability' && httpPort) {
      return {
        tool: 'nuclei',
        step: TOOL_TO_STEP_MAP.nuclei,
        reason: 'Default: HTTP port detected, running vulnerability scan',
        parameters: { port: httpPort.port, service: 'http' }
      };
    }

    if (openPorts.length > 0) {
      return {
        tool: 'searchsploit',
        step: TOOL_TO_STEP_MAP.searchsploit,
        reason: 'Default: searching exploits for discovered services',
        parameters: { port: openPorts[0].port, service: openPorts[0].service }
      };
    }

    return {
      tool: 'nmap',
      step: TOOL_TO_STEP_MAP.nmap,
      reason: 'Default: need port discovery first',
      parameters: { port: 0, service: null }
    };
  }

  async selectTool(discoveredInfo, goal, stepName = null) {
    if (!this.enabled) {
      return this.getDefaultToolSelection(goal, stepName);
    }

    if (stepName && TOOL_CAPABILITY_MAP[stepName]) {
      const allowedTools = TOOL_CAPABILITY_MAP[stepName];
      let selectedTool = allowedTools[Math.floor(Math.random() * allowedTools.length)];
      
      // 🛡️ ARCHITECTURAL OVERRIDE: Force tcp_connect for port_scan (VM reliability)
      // Do not trust AI or random selection - tcp_connect is 100% reliable
      if (stepName === 'port_scan') {
        console.log(`[Architecture] ⚠️ Overriding AI/random choice (${selectedTool}) -> Forcing 'tcp_connect' for VM reliability.`);
        selectedTool = 'tcp_connect';
      }
      
      return {
        tool: selectedTool,
        reason: `Capability-mapped: ${stepName} requires ${STEP_CATEGORY_MAP[stepName]} tool`,
        priority: 8,
        category: STEP_CATEGORY_MAP[stepName]
      };
    }

    try {
      const prompt = `Given:
- Discovered services: ${JSON.stringify(discoveredInfo)}
- Goal: ${goal}
- Step: ${stepName || 'unknown'}

Select the best tool for the next scan phase. Return JSON:
{
  "tool": "tool_name",
  "reason": "why this tool",
  "priority": 1-10,
  "category": "network|info|dns"
}`;
      const response = await this.callGemini(prompt);
      return this.parseToolSelectionWithCategory(response);
    } catch (error) {
      return this.getDefaultToolSelection(goal, stepName);
    }
  }

  parseToolSelectionWithCategory(response) {
    try {
      const jsonMatch = response.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        return JSON.parse(jsonMatch[0]);
      }
    } catch (error) {}
    return { tool: 'tcp_connect', reason: 'Default selection (reliability mode)', priority: 5, category: 'network' };
  }

  getDefaultToolSelection(goal, stepName = null) {
    if (stepName && TOOL_CAPABILITY_MAP[stepName]) {
      const tool = TOOL_CAPABILITY_MAP[stepName][0];
      const selections = {
        discover: { tool, reason: `Default for ${stepName}`, priority: 8, category: STEP_CATEGORY_MAP[stepName] },
        vulnerability: { tool, reason: `Default for ${stepName}`, priority: 7, category: STEP_CATEGORY_MAP[stepName] },
        network_map: { tool, reason: `Default for ${stepName}`, priority: 9, category: STEP_CATEGORY_MAP[stepName] },
        fingerprint: { tool, reason: `Default for ${stepName}`, priority: 6, category: STEP_CATEGORY_MAP[stepName] },
        research: { tool, reason: `Default for ${stepName}`, priority: 7, category: STEP_CATEGORY_MAP[stepName] },
        exploit: { tool, reason: `Default for ${stepName}`, priority: 9, category: STEP_CATEGORY_MAP[stepName] },
        full: { tool, reason: `Default for ${stepName}`, priority: 10, category: STEP_CATEGORY_MAP[stepName] }
      };
      return selections[goal] || selections.discover;
    }

    const selections = {
      discover: { tool: 'tcp_connect', reason: 'Standard port discovery', priority: 8, category: 'network' },
      vulnerability: { tool: 'nvd_lookup', reason: 'Vulnerability lookup', priority: 7, category: 'info' },
      network_map: { tool: 'ping_sweep', reason: 'Host discovery', priority: 9, category: 'network' },
      fingerprint: { tool: 'banner_grabber', reason: 'Service fingerprinting', priority: 6, category: 'network' },
      research: { tool: 'cve_search', reason: 'CVE research', priority: 7, category: 'info' },
      exploit: { tool: 'exploit_engine', reason: 'Exploitation phase', priority: 9, category: 'exploitation' },
      full: { tool: 'tcp_connect', reason: 'Full scan mode (reliability mode)', priority: 10, category: 'network' }
    };
    return selections[goal] || selections.discover;
  }

  isEnabled() {
    return this.enabled;
  }

  getStatus() {
    return {
      enabled: this.enabled,
      model: this.model,
      cacheSize: this.cache.size,
      apiKeyConfigured: !!this.apiKey
    };
  }
}

export default AIOrchestrator;