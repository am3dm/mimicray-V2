# Noexis Mimicry v2.0 — Usage Guide

## Getting Started

### Running the Tool

```bash
# Method 1: Direct from source
node bin/mimicry.js              # Interactive menu
node bin/mimicry.js -h           # Show help
node bin/mimicry.js scan 192.168.1.1  # Run a scan

# Method 2: Add an alias in ~/.bashrc
alias mimicry='node /path/to/mimicry/bin/mimicry.js'
```

### Interactive Mode

```
┌─────────────────────────────────────────────────┐
│  Noexis Mimicry v2.0 — Security Assessment      │
└─────────────────────────────────────────────────┘

  Scan   — Start a security assessment
  List   — View previous scans
  Stats  — View statistics
  Goals  — View available assessment goals
  Help   — Show help information
  Exit   — Exit the application
```

## Commands

### `mimicry scan <target> [options]`

Run a security assessment against a target.

```bash
mimicry scan 192.168.1.1 --ports=1-1000 --goal=vulnerability
```

**Options:**

| Option | Description | Default |
|--------|-------------|---------|
| `--ports=<ports>` | Port list or range (e.g., `22,80,443` or `1-1000`) | Common ports |
| `--goal=<goal>` | Assessment goal | `discover` |
| `--workers=<n>` | Number of parallel workers | `4` |
| `--lambda=<n>` | Stealth level (jitter) | `5` |
| `--lhost=<ip>` | Local host IP | Auto-detected |
| `--expert-mode` | Enable expert post-scan review | Disabled |

### `mimicry list`

Display all previous scans with their status and results.

### `mimicry stats`

Display aggregate statistics: total scans, completed scans, open ports found, most scanned targets.

### `mimicry goals`

Display all available assessment goals with their descriptions.

## Available Goals

| Goal | Description |
|------|-------------|
| `discover` | Port and service discovery |
| `vulnerability` | Vulnerability assessment |
| `web_deep` | Deep web application assessment |
| `infrastructure` | Infrastructure security review |
| `ad_assess` | Active Directory security assessment |
| `cloud_assess` | Cloud and container security review |
| `exploit` | Controlled exploit verification |
| `full` | Comprehensive assessment (all modules) |

## Examples

```bash
# Quick port discovery
mimicry scan 10.0.0.1 --goal=discover

# Full vulnerability assessment
mimicry scan 10.0.0.1 --goal=vulnerability --ports=1-65535

# Web application deep scan
mimicry scan 10.0.0.1 --goal=web_deep --ports=80,443,8080

# Active Directory assessment with expert review
mimicry scan 10.0.0.1 --goal=ad_assess --expert-mode

# Comprehensive assessment
mimicry scan 10.0.0.1 --goal=full --expert-mode
```

## Requirements

- Root/sudo privileges are required for SYN scans, OS detection, and certain assessment features.
- External tools (nmap, nuclei, etc.) must be installed separately. See `scripts/install-deps.sh` for automated installation.

## Legal Notice

**Always ensure you have proper written authorization before scanning any network or system. Unauthorized scanning is illegal in most jurisdictions.**
