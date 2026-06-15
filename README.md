# Noexis Mimicry v2.0

## Intelligent Security Assessment Orchestration Framework

Noexis Mimicry is an open-source security assessment orchestration layer that unifies 18+ specialized penetration testing and vulnerability assessment tools behind a single, goal-driven interface. It is designed for authorized security professionals, red teams, and compliance auditors who need to conduct structured, repeatable security assessments.

---

## Table of Contents

- [Overview](#overview)
- [Why JavaScript?](#why-javascript)
- [Features](#features)
- [Architecture](#architecture)
- [Supported Tools](#supported-tools)
- [Scan Goals](#scan-goals)
- [Installation](#installation)
- [Usage](#usage)
- [Configuration](#configuration)
- [Database](#database)
- [Reporting](#reporting)
- [Legal Disclaimer](#legal-disclaimer)
- [License](#license)

---

## Overview

Mimicry v2.0 orchestrates industry-standard security tools through a unified adapter architecture. Rather than replacing existing tools, it wraps them in a consistent interface, manages their execution lifecycle, and correlates their output into structured reports.

The framework uses a **goal-based orchestration model**: you define a high-level assessment goal (e.g., "vulnerability assessment" or "web application deep scan"), and Mimicry decomposes it into an ordered chain of tool executions, each handled by the appropriate adapter.

---

## Why JavaScript?

Mimicry is built with **JavaScript (Node.js, ESM modules)** for several deliberate reasons:

1. **Universal Accessibility**: JavaScript is one of the most widely known programming languages. Security professionals, system administrators, and developers can all read, modify, and extend the codebase without learning a new language.

2. **Rich Ecosystem (npm)**: Node.js provides access to a vast library of packages for HTTP APIs, database connectivity, XML/JSON parsing, process management, and more — all essential for orchestrating external CLI tools.

3. **Async I/O Model**: Security tools are invoked as external child processes. Node.js's non-blocking event loop handles concurrent tool execution, process spawning, and I/O buffering efficiently without multi-threading complexity.

4. **Cross-Platform**: Node.js runs on Linux, macOS, and Windows, making the framework accessible across different assessment environments.

5. **Rapid Prototyping**: The dynamic nature of JavaScript allows fast iteration on adapter logic, goal definitions, and reporting templates.

6. **ESM Module System**: Modern ES Modules provide clean dependency management, tree-shaking, and a clear import/export structure that keeps the codebase maintainable.

---

## Features

- **Goal-Based Orchestration**: Define high-level assessment goals that are automatically decomposed into ordered tool execution chains.
- **18+ Tool Adapters**: Unified wrappers for Nmap, Nuclei, OWASP ZAP, FFuF, SQLmap, Commix, Hydra, Metasploit, BloodHound, Responder, NetExec, Impacket, RouterSploit, Pacu, CDK, SearchSploit, and more.
- **AI-Powered Analysis**: Optional Gemini AI integration for intelligent tool selection, exploit recommendations, and expert-level security review.
- **Structured Storage**: SQLite database for scan history, vulnerability tracking, fingerprints, and AI decision logging.
- **Professional Reporting**: Generate structured penetration test reports with executive summaries, technical risk analysis, evidence documentation, remediation steps, and compliance impact (PCI-DSS, HIPAA, GDPR, SOC 2).
- **Expert Review Mode**: CISSP-level automated security review with risk ratings and compliance mapping.
- **Interactive CLI**: User-friendly interactive menu with inquirer-based prompts.
- **Unified Output Schema**: All adapters normalize results to a consistent format for downstream processing.
- **Timeout Management**: Wall-clock timeouts with SIGTERM → SIGKILL escalation for all external tool executions.
- **False-Positive Protection**: Partial execution detection and status tracking.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     CLI / Interactive Menu                   │
│                        src/index.js                         │
└──────────────────────────┬──────────────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│                     Goal Engine                              │
│                   src/orchestrator/goal.js                  │
│  Maps goals → ordered step chains                           │
│  discover | vulnerability | web_deep | infrastructure |     │
│  ad_assess | cloud_assess | exploit | full                  │
└──────────────────────────┬──────────────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│                   Shadow Scanner                             │
│                  src/scanner/shadow.js                      │
│  Orchestrates step execution, manages lifecycle             │
└──────────┬──────────────────────────────────┬───────────────┘
           │                                  │
           ▼                                  ▼
┌──────────────────────┐          ┌──────────────────────────┐
│   Adapter Pipeline   │          │    AI Orchestrator       │
│  src/adapters/       │          │  src/orchestrator/ai.js  │
│                      │          │  Tool selection,         │
│  nmap, nuclei, zap,  │          │  exploit recommendations │
│  ffuf, sqlmap,       │          └──────────────────────────┘
│  commix, hydra,      │
│  metasploit,         │          ┌──────────────────────────┐
│  bloodhound,         │          │   Expert Reviewer        │
│  responder, netexec, │          │ src/orchestrator/        │
│  impacket, pacu,     │          │   expert-review.js       │
│  cdk, routersploit,  │          │  CISSP-level review      │
│  searchsploit        │          └──────────────────────────┘
└──────────┬───────────┘
           │
           ▼
┌─────────────────────────────────────────────────────────────┐
│              Intelligence Layer                              │
│  src/intelligence/                                          │
│  exploit-engine | msf-bridge | brute-engine |              │
│  version-mapper | reporter | wordlist-generator            │
└──────────────────────────┬──────────────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│              SQLite Database                                 │
│             src/database/index.js                           │
│  scans | scan_results | fingerprints | exploits |           │
│  scan_goals | ai_decisions | tool_executions               │
└─────────────────────────────────────────────────────────────┘
```

### Adapter Architecture

All tool adapters extend `BaseAdapter` and implement a unified interface:

```
BaseAdapter
  ├── execute(params)          → lifecycle management
  ├── bootstrap()              → daemon start (optional)
  ├── _doExecute(params)       → tool-specific logic (override)
  ├── teardown()               → daemon stop (optional)
  ├── _spawnTool(cmd, timeout) → safe child process execution
  └── _makeResult(...)         → unified output schema
```

**Unified Output Schema:**
```json
{
  "target": "192.168.1.1",
  "port": 80,
  "service": "http",
  "success": true,
  "vulnerabilities": [],
  "sessionId": null,
  "rawOutput": "",
  "error": null,
  "adapter": "nmap"
}
```

---

## Supported Tools

| Tool | Category | Adapter |
|------|----------|---------|
| Nmap | Reconnaissance | `NmapAdapter` |
| Nuclei | Web Scanning | `NucleiAdapter` |
| OWASP ZAP | Web Application Security | `ZapAdapter` |
| FFuF | Web Fuzzing | `FFuFAdapter` |
| SQLmap | SQL Injection Detection | `SQLmapAdapter` |
| Commix | OS Command Injection | `CommixAdapter` |
| Hydra | Credential Assessment | `HydraAdapter` |
| Metasploit | Exploit Verification | `MetasploitAdapter` |
| BloodHound | Active Directory Assessment | `BloodHoundAdapter` |
| Responder | Network Protocol Testing | `ResponderAdapter` |
| NetExec | Lateral Movement Assessment | `NetExecAdapter` |
| Impacket | AD/SMB/LDAP Enumeration | `ImpacketAdapter` |
| RouterSploit | IoT/Router Assessment | `RouterSploitAdapter` |
| Pacu | AWS Security Review | `PacuAdapter` |
| CDK | Container Security | `CDKAdapter` |
| SearchSploit | Exploit Database Lookup | `SearchSploitAdapter` |
| Exploit Engine | CVE Search | `ExploitAdapter` |
| Brute Engine | Credential Testing | `BruteForceAdapter` |

---

## Scan Goals

| Goal | Description | Steps |
|------|-------------|-------|
| `discover` | Port discovery | nmap_discovery → nmap_scan |
| `vulnerability` | Vulnerability assessment | nmap_scan → exploit_search → nuclei_scan |
| `web_deep` | Deep web application assessment | nmap_scan → zap_scan → ffuf_scan → sqlmap_scan → commix_scan |
| `infrastructure` | Infrastructure security review | nmap_scan → routersploit_scan → searchsploit_lookup |
| `ad_assess` | Active Directory security assessment | nmap_scan → bloodhound_map → responder_poison → hydra_brute → netexec_move → impacket_enum |
| `cloud_assess` | Cloud & container security review | nmap_scan → cdk_breakout → pacu_enum |
| `exploit` | Controlled exploit verification | nmap_scan → exploit_search → hydra_brute → msf_execute → session_track |
| `full` | Comprehensive assessment | All 10 steps combined |

---

## Installation

### Prerequisites

- **Node.js** v18 or higher
- **npm** v9 or higher
- **Root/sudo** access (for SYN scans, OS detection, and certain tools)

### Quick Start

```bash
# Clone the repository
git clone git@github.com:am3dm/mimicray-V2.git
cd mimicray-V2

# Install dependencies
npm install

# Copy and configure environment variables
cp .env.example .env
# Edit .env with your settings

# Run the interactive CLI
node bin/mimicry.js
```

### Full Arsenal Deployment (Kali/Parrot/Ubuntu)

```bash
chmod +x scripts/install-deps.sh
sudo ./scripts/install-deps.sh
```

This installs all supported security tools: nmap, hydra, metasploit, sqlmap, zaproxy, commix, nuclei, ffuf, responder, neo4j, impacket, netexec, bloodhound, routersploit, pacu, and cdk.

### Docker

```bash
docker build -t mimicry .
docker run -it --rm --net=host mimicry
```

---

## Usage

### Interactive Mode

```bash
node bin/mimicry.js
```

This launches an interactive menu with options to scan, list previous scans, view statistics, and explore available goals.

### CLI Mode

```bash
# Basic port discovery
node bin/mimicry.js scan 192.168.1.1 --goal=discover

# Vulnerability assessment on specific ports
node bin/mimicry.js scan 192.168.1.1 --ports=22,80,443,3306 --goal=vulnerability

# Deep web application scan
node bin/mimicry.js scan 192.168.1.1 --goal=web_deep

# Full comprehensive assessment with expert review
node bin/mimicry.js scan 192.168.1.1 --goal=full --expert-mode

# Active Directory assessment
node bin/mimicry.js scan 10.0.0.1 --goal=ad_assess

# Cloud and container security review
node bin/mimicry.js scan 10.0.0.1 --goal=cloud_assess
```

### Options

| Option | Description | Default |
|--------|-------------|---------|
| `--ports=<ports>` | Port list or range (e.g., `22,80,443` or `1-1000`) | Common ports |
| `--goal=<goal>` | Assessment goal | `discover` |
| `--workers=<n>` | Number of parallel workers | `4` |
| `--lambda=<n>` | Stealth level (Poisson jitter) | `5` |
| `--lhost=<ip>` | Local host IP for reverse callbacks | Auto-detected |
| `--expert-mode` | Enable CISSP-level post-scan review | Disabled |

### Programmatic API

```js
import { quickScan } from './src/scanner/shadow.js';

const result = await quickScan('192.168.1.1', '22,80,443');
console.log(`Found ${result.openPorts} open ports`);
```

---

## Configuration

Environment variables (`.env`):

```env
# Gemini AI API Key (optional, for AI-powered features)
GEMINI_API_KEY=your_gemini_api_key_here

# Neo4j (required for BloodHound/AD assessment)
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=neo4j

# Scan settings
DEFAULT_TIMEOUT=30000
DEFAULT_LAMBDA=5

# Exploit engine settings
EXPLOITDB_PATH=/opt/exploitdb
EXPLOIT_CACHE_TIMEOUT=3600000
MAX_EXPLOIT_RESULTS=10
```

---

## Database

Mimicry uses **SQLite** via `better-sqlite3` for persistent storage. The database is created automatically at `data/scans.db`.

### Tables

| Table | Purpose |
|-------|---------|
| `scans` | Scan metadata (target, status, timestamps) |
| `scan_results` | Individual port/service findings |
| `fingerprints` | OS and service fingerprint cache |
| `exploits` | Known CVE/exploit database |
| `scan_goals` | Goal decomposition and progress |
| `ai_decisions` | AI tool selection decisions |
| `tool_executions` | Tool execution history |

---

## Reporting

Mimicry generates structured Markdown reports including:

- **Executive Summary**: Business-level risk overview
- **Technical Risk Analysis**: CVSS scores, exploitability, attack vectors
- **Evidence Documentation**: Log excerpts and session evidence
- **Remediation Steps**: Immediate, short-term, and long-term actions
- **Compliance Impact**: PCI-DSS, HIPAA, GDPR, SOC 2 mapping
- **Forensic Trace**: Artifact paths and scan metadata

Reports are saved to the `reports/` directory.

---

## Legal Disclaimer

**This tool is intended exclusively for authorized security testing and educational purposes.**

- Always obtain **written authorization** before scanning any network, system, or application that you do not own or manage.
- Unauthorized access to computer systems is illegal under computer fraud and abuse laws in most jurisdictions.
- The authors and contributors of this project are **not responsible** for any misuse or damage caused by this tool.
- Use of this tool implies acceptance of full responsibility for all actions performed with it.

See [DISCLAIMER.md](./DISCLAIMER.md) for the full liability waiver.

---

## License

MIT License — Noexis Security Framework

Copyright (c) 2025 Noexis Security

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
