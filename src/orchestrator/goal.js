import { VersionMapper } from '../intelligence/version-mapper.js';
import logger from '../utils/logger.js';

/**
 * GoalEngine v2.0 — maps scan goals to ordered adapter step chains.
 *
 * Each step name corresponds to an adapter key in STEP_ADAPTER_MAP (registry).
 * Remaining steps (arp_scan, traceroute, reverse_dns, fingerprint_detect) are
 * still executed natively — but now run via the adapter pipeline for steps
 * that have a registered adapter.
 */
const GOAL_STEPS = {
  discover: {
    name: 'Port Discovery',
    description: 'Discover open ports and services',
    steps: ['nmap_discovery', 'nmap_scan']
  },
  vulnerability: {
    name: 'Vulnerability Assessment',
    description: 'Find known vulnerabilities',
    steps: ['nmap_scan', 'exploit_search', 'nuclei_scan']
  },
  web_deep: {
    name: 'Deep Web Scan',
    description: 'Full web application assessment: spidering, fuzzing, SQLi, OS injection',
    steps: ['nmap_scan', 'zap_scan', 'ffuf_scan', 'sqlmap_scan', 'commix_scan']
  },
  infrastructure: {
    name: 'Infrastructure Assessment',
    description: 'Router/IoT security assessment + ExploitDB lookup',
    steps: ['nmap_scan', 'routersploit_scan', 'searchsploit_lookup']
  },
  ad_assess: {
    name: 'Active Directory Assessment',
    description: 'AD mapping, credential testing, lateral movement assessment',
    steps: [
      'nmap_scan', 'bloodhound_map', 'responder_poison',
      'hydra_brute', 'netexec_move', 'impacket_enum'
    ]
  },
  cloud_assess: {
    name: 'Cloud & Container Assessment',
    description: 'Container security assessment + AWS configuration review',
    steps: ['nmap_scan', 'cdk_breakout', 'pacu_enum']
  },
  exploit: {
    name: 'Controlled Exploit Verification',
    description: 'Research vulnerabilities and verify exploits in controlled conditions',
    steps: ['nmap_scan', 'exploit_search', 'hydra_brute', 'msf_execute', 'session_track']
  },
   full: {
    name: 'Comprehensive Assessment',
    description: 'Complete end-to-end security orchestration',
    steps: [
      'nmap_discovery', 'nmap_scan', 'bloodhound_map',
      'zap_scan', 'nuclei_scan', 'ffuf_scan', 'exploit_search',
      'hydra_brute', 'msf_execute', 'session_track'
    ]
  }
};

/** Legacy TOOL_MAPPING kept for backward-compat (goal.js consumers). */
const TOOL_MAPPING = {
  nmap_discovery:  { tools: ['nmap discovery'], description: 'Ping/host discovery sweep' },
  nmap_scan:       { tools: ['nmap'], description: 'Full port and version scan' },
  exploit_search:  { tools: ['exploit'], description: 'Search exploits by service+version' },
  nuclei_scan:     { tools: ['nuclei'], description: 'Nuclei template-driven web scan' },
  zap_scan:        { tools: ['zap'], description: 'OWASP ZAP deep web scan' },
  ffuf_scan:       { tools: ['ffuf'], description: 'Directory / endpoint fuzzing' },
   sqlmap_scan:     { tools: ['sqlmap'], description: 'SQL injection detection' },
  commix_scan:     { tools: ['commix'], description: 'OS command injection detection' },
   routersploit_scan: { tools: ['routersploit'], description: 'Router/IoT security assessment' },
  searchsploit_lookup: { tools: ['searchsploit'], description: 'ExploitDB search' },
   hydra_brute:     { tools: ['hydra'], description: 'Credential strength testing (SSH/FTP/RDP/HTTP)' },
  bloodhound_map:  { tools: ['bloodhound'], description: 'AD privilege path discovery' },
   responder_poison: { tools: ['responder'], description: 'LLMNR/NBT-NS security testing' },
   netexec_move:    { tools: ['netexec'], description: 'Lateral movement assessment (NxC / CME)' },
   impacket_enum:   { tools: ['impacket'], description: 'SMB/LDAP security enumeration' },
   cdk_breakout:    { tools: ['cdk'], description: 'Docker container security assessment' },
   pacu_enum:       { tools: ['pacu'], description: 'AWS security configuration review' },
   msf_execute:     { tools: ['metasploit'], description: 'Controlled exploit verification' },
  session_track:   { tools: ['metasploit'], description: 'Session tracking and forensics' }
};

export class GoalEngine {
  constructor(options = {}) {
    this.defaultGoal = options.defaultGoal || 'discover';
    this.strictOrder = options.strictOrder ?? true;
    this.versionMapper = new VersionMapper();
  }

  getAvailableGoals() {
    return Object.keys(GOAL_STEPS).map(key => ({
      id: key,
      name: GOAL_STEPS[key].name,
      description: GOAL_STEPS[key].description
    }));
  }

  decomposeGoal(goal) {
    const goalConfig = GOAL_STEPS[goal];
    if (!goalConfig) {
      throw new Error(`Unknown goal: ${goal}`);
    }

    const steps = [];
    for (const stepName of goalConfig.steps) {
      const toolConfig = TOOL_MAPPING[stepName];
      steps.push({
        name: stepName,
        description: toolConfig?.description || stepName,
        tools: toolConfig?.tools || [stepName]
      });
    }

    return {
      goal,
      goalName: goalConfig.name,
      description: goalConfig.description,
      steps,
      totalSteps: steps.length
    };
  }

  getStepTools(stepName) {
    return TOOL_MAPPING[stepName]?.tools || [];
  }

  getAllTools() {
    const tools = new Set();
    for (const mapping of Object.values(TOOL_MAPPING)) {
      for (const tool of mapping.tools) tools.add(tool);
    }
    return Array.from(tools);
  }

  validateGoal(goal) {
    return GOAL_STEPS.hasOwnProperty(goal);
  }

  getNextStep(currentStep, results) {
    const goal = results.goal || this.defaultGoal;
    const decomposition = this.decomposeGoal(goal);
    const stepIndex = decomposition.steps.findIndex(s => s.name === currentStep);
    if (stepIndex === -1 || stepIndex >= decomposition.steps.length - 1) return null;
    return decomposition.steps[stepIndex + 1].name;
  }

  shouldProceed(currentStep, stepResults) {
    switch (currentStep) {
      case 'nmap_discovery': return stepResults.hostsFound > 0;
      case 'nmap_scan': return stepResults.portsScanned > 0;
      default: return true;
    }
  }
}

export { GOAL_STEPS, TOOL_MAPPING };
export default GoalEngine;
