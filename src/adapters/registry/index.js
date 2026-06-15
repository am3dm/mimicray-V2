/**
 * adapters/registry/index.js v2.0 — central registry for all Tool Adapters.
 *
 * Adapter name → class mapping
 * ─────────────────────────────────────────────────────────────────────
 *  nmap            → NmapAdapter
 *  nuclei          → NucleiAdapter
 *  zap             → ZapAdapter
 *  ffuf            → FFuFAdapter
 *  sqlmap          → SQLmapAdapter
 *  commix          → CommixAdapter
 *  routersploit    → RouterSploitAdapter
 *  searchsploit    → SearchSploitAdapter
 *  hydra           → HydraAdapter
 *  netexec         → NetExecAdapter
 *  bloodhound      → BloodHoundAdapter
 *  cdk             → CDKAdapter
 *  pacu            → PacuAdapter
 *  metasploit      → MetasploitAdapter        (carried forward)
 *  impacket        → ImpacketAdapter           (carried forward)
 *  exploit         → ExploitAdapter            (carried forward)
 *  bruteforce      → BruteForceAdapter         (carried forward → thin Hydra wrapper)
 */

import BaseAdapter from '../base-adapter.js';

// v2.0 adapters
import NmapAdapter from '../nmap-adapter.js';
import ZapAdapter from '../zap-adapter.js';
import FFuFAdapter from '../ffuf-adapter.js';
import SQLmapAdapter from '../sqlmap-adapter.js';
import CommixAdapter from '../commix-adapter.js';
import RouterSploitAdapter from '../routersploit-adapter.js';
import SearchSploitAdapter from '../searchsploit-adapter.js';
import HydraAdapter from '../hydra-adapter.js';
import NetExecAdapter from '../netexec-adapter.js';
import BloodHoundAdapter from '../bloodhound-adapter.js';
import ResponderAdapter from '../responder-adapter.js';
import CDKAdapter from '../cdk-adapter.js';
import PacuAdapter from '../pacu-adapter.js';

// Carried-forward adapters (same directory)
import MetasploitAdapter from '../metasploit-adapter.js';
import ExploitAdapter from '../exploit-adapter.js';
import BruteForceAdapter from '../bruteforce-adapter.js';
import NucleiAdapter from '../nuclei-adapter.js';
import ImpacketAdapter from '../impacket-adapter.js';

/** Map of adapter name → factory function. */
export const ADAPTER_REGISTRY = {
  // Recon
  nmap: (opts) => new NmapAdapter({ timeoutMs: opts.timeout, options: opts, db: opts.db, scanId: opts.scanId }),
  nuclei: (opts) => new NucleiAdapter({ nucleiPath: opts.nucleiPath, templatesPath: opts.templatesPath, severity: opts.severity, timeoutMs: opts.timeoutMs, concurrent: opts.concurrent, db: opts.db, scanId: opts.scanId }),

  // Web
  zap: (opts) => new ZapAdapter({ zapPath: opts.zapPath, javaPath: opts.javaPath, zapDir: opts.zapDir, timeoutMs: opts.timeoutMs, db: opts.db, scanId: opts.scanId }),
  ffuf: (opts) => new FFuFAdapter({ ffufPath: opts.ffufPath, wordlistPath: opts.wordlistPath, timeoutMs: opts.timeoutMs }),
  sqlmap: (opts) => new SQLmapAdapter({ sqlmapDir: opts.sqlmapDir, timeoutMs: opts.timeoutMs, db: opts.db, scanId: opts.scanId }),
  commix: (opts) => new CommixAdapter({ commixPath: opts.commixPath, timeoutMs: opts.timeoutMs, db: opts.db, scanId: opts.scanId }),

  // Infrastructure
  routersploit: (opts) => new RouterSploitAdapter({ rsfPath: opts.rsfPath, timeoutMs: opts.timeoutMs }),
  searchsploit: (opts) => new SearchSploitAdapter({ timeoutMs: opts.timeoutMs, db: opts.db, scanId: opts.scanId }),

  // Brute-force
  hydra: (opts) => new HydraAdapter({ hydraPath: opts.hydraPath, timeoutMs: opts.timeoutMs }),

  // Active Directory
  netexec: (opts) => new NetExecAdapter({ netexecPath: opts.netexecPath, timeoutMs: opts.timeoutMs, db: opts.db, scanId: opts.scanId }),
  bloodhound: (opts) => new BloodHoundAdapter({
    domain: opts.domain, dcIp: opts.dcIp, username: opts.username, password: opts.password,
    neo4jPath: opts.neo4jPath, bloodhoundPath: opts.bloodhoundPath, tempDir: opts.tempDir,
    timeoutMs: opts.timeoutMs, db: opts.db, scanId: opts.scanId
  }),
  responder: (opts) => new ResponderAdapter({ responderPath: opts.responderPath, interface: opts.interface, timeoutMs: opts.timeoutMs }),

  // Cloud / Containers
  cdk: (opts) => new CDKAdapter({ cdkPath: opts.cdkPath, timeoutMs: opts.timeoutMs }),
  pacu: (opts) => new PacuAdapter({ pacuPath: opts.pacuPath, timeoutMs: opts.timeoutMs, db: opts.db, scanId: opts.scanId }),

  // Carried forward
  metasploit: (opts) => new MetasploitAdapter({ lhost: opts.lhost, timeout: opts.timeout, db: opts.db, scanId: opts.scanId, autoConfirm: opts.autoConfirm, payloadDir: opts.payloadDir, msfPath: opts.msfPath }),
  exploit: (opts) => new ExploitAdapter({ cacheTimeout: opts.cacheTimeout, maxResults: opts.maxResults, db: opts.db, scanId: opts.scanId }),
  bruteforce: (opts) => new BruteForceAdapter({ maxAttempts: opts.maxAttempts, timeout: opts.timeout, db: opts.db, scanId: opts.scanId }),
  impacket: (opts) => new ImpacketAdapter({ tool: opts.tool || 'secretsdump', username: opts.username, password: opts.password, timeoutMs: opts.timeoutMs, db: opts.db, scanId: opts.scanId })
};

/* ─── Step → Adapter mapping ─────────────────────────────────────────────── */
export const STEP_ADAPTER_MAP = {
  // v2.0 (carried)
  msf_execute:     'metasploit',
  session_track:   'metasploit',
  exploit_search:  'exploit',
  brute_force:     'bruteforce',
  nuclei_scan:     'nuclei',
  smb_enum:        'impacket',

   // v2.0
  nmap_discovery:  'nmap',
  nmap_scan:       'nmap',
  zap_scan:        'zap',
  ffuf_scan:       'ffuf',
  sqlmap_scan:     'sqlmap',
  commix_scan:     'commix',
  routersploit_scan: 'routersploit',
  searchsploit_lookup: 'searchsploit',
  hydra_brute:     'hydra',
  bloodhound_map:  'bloodhound',
  responder_poison: 'responder',
  netexec_move:    'netexec',
  cdk_breakout:    'cdk',
  pacu_enum:       'pacu'
};

/**
 * Resolve a step name to a pre-configured adapter instance.
 */
export function getAdapterByStep(stepName, opts = {}) {
  const adapterName = STEP_ADAPTER_MAP[stepName];
  if (!adapterName) return null;
  const factory = ADAPTER_REGISTRY[adapterName];
  if (!factory) return null;
  return factory(opts);
}

export const ADAPTER_STEP_NAMES = Object.keys(STEP_ADAPTER_MAP);

export const ADAPTER_META = {
  nmap:          { label: 'Nmap Port Scanner',      description: 'SYN/Connect/UDP stealth scan via nmap -oX', category: 'reconnaissance', requires: ['nmap'] },
  nuclei:        { label: 'Nuclei Web Scanner',    description: 'YAML-template-driven vulnerability scan', category: 'web', requires: ['nuclei'] },
  zap:           { label: 'OWASP ZAP Deep Scan',  description: 'Spidering + active scanning via ZAP REST API', category: 'web', requires: ['zap'] },
  ffuf:          { label: 'FFuF Fuzzer',           description: 'Directory/endpoint discovery', category: 'web', requires: ['ffuf'] },
  sqlmap:        { label: 'SQLmap',                description: 'SQL injection exploitation via sqlmapapi', category: 'web', requires: ['sqlmap'] },
  commix:        { label: 'Commix',                description: 'OS command injection detection', category: 'web', requires: ['commix'] },
  routersploit:  { label: 'RouterSploit',          description: 'Router and IoT device exploitation', category: 'infrastructure', requires: ['routersploit'] },
  searchsploit:  { label: 'SearchSploit',          description: 'ExploitDB CVE/text search', category: 'reconnaissance', requires: ['searchsploit'] },
   hydra:         { label: 'Hydra',                  description: 'Credential strength testing (SSH/FTP/RDP/HTTP)', category: 'remote_access', requires: ['hydra'] },
  netexec:       { label: 'NetExec (CrackMapExec)', description: 'Pass-The-Hash, password spraying, SMB/WMI', category: 'active_directory', requires: ['netexec'] },
  bloodhound:    { label: 'BloodHound',             description: 'AD privilege graph + shortest path to DA', category: 'active_directory', requires: ['neo4j', 'bloodhound-python'] },
   responder:     { label: 'Responder',              description: 'LLMNR/NBT-NS security testing to identify credential exposure', category: 'active_directory', requires: ['responder'] },
   cdk:           { label: 'CDK Container Security',    description: 'Container security assessment via CDK', category: 'cloud_containers', requires: ['cdk'] },
   pacu:          { label: 'Pacu AWS Security',               description: 'AWS security configuration review (S3, IAM, Lambda)', category: 'cloud_containers', requires: ['pacu'] },
   metasploit:    { label: 'Metasploit',             description: 'Controlled exploit verification framework', category: 'exploitation', requires: ['msfconsole'] },
  exploit:       { label: 'Exploit Search',         description: 'CVE/exploit database search', category: 'reconnaissance', requires: [] },
   bruteforce:    { label: 'Credential Assessment',            description: 'Credential strength testing via Hydra', category: 'remote_access', requires: ['hydra'] },
   impacket:      { label: 'Impacket',               description: 'AD/SMB/LDAP security enumeration', category: 'active_directory', requires: ['python3', 'impacket'] }
};

export function createAdapter(name, opts = {}) {
  const factory = ADAPTER_REGISTRY[name];
  if (!factory) throw new Error(`Unknown adapter: "${name}". Available: ${Object.keys(ADAPTER_REGISTRY).join(', ')}`);
  return factory(opts);
}

export function createAllAdapters(opts = {}) {
  const map = {};
  for (const [name, factory] of Object.entries(ADAPTER_REGISTRY)) map[name] = factory(opts);
  return map;
}
