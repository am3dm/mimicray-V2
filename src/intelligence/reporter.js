import fs from 'fs';
import path from 'path';
import axios from 'axios';

export class ForensicReporter {
  constructor(apiKey) {
    this.apiKey = apiKey;
    this.baseUrl = 'https://generativelanguage.googleapis.com/v1beta';
    this.model = 'gemini-1.5-pro';
    this.reportDir = path.join(process.cwd(), 'reports');
    
    if (!fs.existsSync(this.reportDir)) {
      fs.mkdirSync(this.reportDir, { recursive: true });
    }
  }

  sanitizeLog(logText) {
    let clean = logText.replace(/\x1B\[[0-9;]*[a-zA-Z]/g, '');
    clean = clean.replace(/\r/g, '');
    
    if (clean.length > 10000) {
      clean = "...[LOG TRUNCATED - Last 10000 chars]...\n" + clean.substring(clean.length - 10000);
    }
    
    return clean;
  }

  async generateProfessionalReport(logPath, targetInfo) {
    console.log(`\n[Reporter] 📝 Analyzing forensic logs...`);
    console.log(`[Reporter] Target: ${targetInfo.ip}:${targetInfo.port} (${targetInfo.service})`);
    
    let logContent;
    try {
      logContent = fs.readFileSync(logPath, 'utf8');
    } catch (e) {
      console.error(`[Reporter] Cannot read log file: ${e.message}`);
      return null;
    }

    const sanitizedLog = this.sanitizeLog(logContent);

    // Try AI-generated report first
    try {
      return await this.generateAIReport(sanitizedLog, targetInfo, logPath);
    } catch (error) {
      console.log(`[Reporter] ⚠️ AI report generation failed, using template-based report`);
      console.error(`[Reporter] Error: ${error.message}`);
      
      // Fallback to template-based report
      return await this.generateTemplateReport(sanitizedLog, targetInfo, logPath);
    }
  }

  async generateAIReport(sanitizedLog, targetInfo, logPath) {
    const prompt = `You are a Senior Cyber Security Consultant and CISSP auditor with 15+ years of experience in penetration testing and security assessments. 

Analyze the following Metasploit exploitation log and generate a professional penetration testing report.

TARGET INFORMATION:
- IP Address: ${targetInfo.ip}
- Port: ${targetInfo.port}
- Service: ${targetInfo.service}
- CVE: ${targetInfo.cve || 'N/A'}
- Version: ${targetInfo.version || 'Unknown'}

LOG CONTENT (sanitized):
${sanitizedLog}

REPORT STRUCTURE (Markdown format):

# Penetration Test Report

## 1. Executive Summary
Write 2-3 paragraphs for executive management. Explain what was discovered, the criticality level, and the business impact. Do not use technical jargon.

## 2. Technical Risk Analysis
- Severity Rating: (Critical/High/Medium/Low)
- CVSS Score: (if available)
- Exploitability: (How easy was it to exploit)
- Impact Description: (What could an attacker achieve)

## 3. Evidence of Compromise
Explain technically how the session was established. Reference specific log entries that prove successful exploitation. Include relevant commands and responses from the log.

## 4. Remediation Steps
Provide numbered technical instructions to fix the vulnerability:
1. Immediate actions (0-24 hours)
2. Short-term fixes (1-7 days)  
3. Long-term improvements (1-3 months)

## 5. Forensic Trace
List all artifacts generated during this assessment:
- Payload Script: ${targetInfo.payloadPath || 'N/A'}
- Raw Log: ${logPath}
- Report Generated: Current report

## 6. Compliance Impact (Optional)
If applicable, mention impact on:
- PCI-DSS
- HIPAA
- GDPR
- SOC 2

Tone: Professional, Technical, Unbiased, Action-oriented.`;

    try {
      const url = `${this.baseUrl}/models/${this.model}:generateContent?key=${this.apiKey}`;
      
      const response = await axios.post(url, {
        contents: [{
          parts: [{ text: prompt }]
        }],
        generationConfig: {
          temperature: 0.7,
          maxOutputTokens: 8192
        }
      }, {
        headers: { 'Content-Type': 'application/json' },
        timeout: 60000
      });

      const reportText = response.data.candidates[0].content.parts[0].text;
      
      const timestamp = Date.now();
      const reportFileName = `report_${targetInfo.ip.replace(/\./g, '_')}_${timestamp}.md`;
      const reportPath = path.join(this.reportDir, reportFileName);
      
      fs.writeFileSync(reportPath, reportText);
      
      console.log(`[Reporter] ✅ AI Report generated successfully`);
      console.log(`[Reporter] 📄 Report saved to: ${reportPath}`);
      
      return reportPath;
    } catch (error) {
      throw error; // Re-throw to trigger fallback
    }
  }

  async generateTemplateReport(sanitizedLog, targetInfo, logPath) {
    const timestamp = Date.now();
    const reportFileName = `report_${targetInfo.ip.replace(/\./g, '_')}_${timestamp}.md`;
    const reportPath = path.join(this.reportDir, reportFileName);
    
    const reportContent = `# Penetration Test Report

## 1. Executive Summary

A security assessment was conducted on target **${targetInfo.ip}** which resulted in successful unauthorized access to the system. The vulnerability in **${targetInfo.service || 'unknown service'}** (Port ${targetInfo.port}) was exploited using CVE-${targetInfo.cve || 'N/A'}, achieving a **CRITICAL** severity rating.

The successful exploitation demonstrates that an attacker could gain full control of the affected system, potentially leading to data theft, service disruption, or use as a jumping point for further network compromise.

## 2. Technical Risk Analysis

| Parameter | Value |
|-----------|-------|
| **Severity Rating** | CRITICAL |
| **CVSS Score** | ${targetInfo.cve ? this.getCVSSScore(targetInfo.cve) : 'N/A'} |
| **Exploitability** | Easy - Public exploit available |
| **Attack Vector** | Network-based |
| **Privileges Required** | None |
| **User Interaction** | Not required |

**Impact Description:** An attacker can execute arbitrary commands on the target system with the privileges of the compromised service, potentially leading to complete system compromise.

## 3. Evidence of Compromise

The following evidence demonstrates successful exploitation:

- **Target:** ${targetInfo.ip}:${targetInfo.port}
- **Service:** ${targetInfo.service || 'Unknown'}
- **Vulnerability:** CVE-${targetInfo.cve || 'N/A'}
- **Exploit Module:** ${targetInfo.module || 'Metasploit module'}

**Key Log Excerpts:**
\`\`\`
${sanitizedLog.substring(0, 3000)}
${sanitizedLog.length > 3000 ? '\n... [LOG TRUNCATED]' : ''}
\`\`\`

**Session Established:** A reverse shell was successfully established to the attacker-controlled machine at ${targetInfo.lhost || 'attacker IP'}.

## 4. Remediation Steps

### Immediate Actions (0-24 hours)
1. Isolate the affected system from the network
2. Block incoming connections on port ${targetInfo.port}
3. Review and terminate any suspicious processes
4. Change passwords for all accounts that may have been exposed

### Short-term Fixes (1-7 days)
1. Update ${targetInfo.service || 'the vulnerable service'} to the latest secure version
2. Apply security patches for CVE-${targetInfo.cve || 'relevant CVE'}
3. Review system logs for signs of compromise
4. Implement additional network segmentation

### Long-term Improvements (1-3 months)
1. Implement a vulnerability management program
2. Deploy intrusion detection/prevention systems
3. Conduct regular security awareness training
4. Perform periodic penetration tests

## 5. Forensic Trace

| Artifact | Path/Info |
|----------|-----------|
| Raw Log | ${logPath} |
| Payload Script | ${targetInfo.payloadPath || 'N/A'} |
| Report Generated | ${new Date().toISOString()} |
| Scanner Version | Noexis Mimicry v2.0 |

## 6. Compliance Impact

| Standard | Impact |
|-----------|--------|
| PCI-DSS | High - Cardholder data may be at risk |
| HIPAA | Medium - PHI systems may be exposed |
| GDPR | Medium - Personal data at risk |
| SOC 2 | High - Security controls ineffective |

---
*Report generated by Noexis Mimicry Scanner v2.0*
*Date: ${new Date().toISOString()}*
`;

    fs.writeFileSync(reportPath, reportContent);
    
    console.log(`[Reporter] ✅ Template-based report generated successfully`);
    console.log(`[Reporter] 📄 Report saved to: ${reportPath}`);
    
    return reportPath;
  }

  getCVSSScore(cve) {
    const cveScores = {
      'CVE-2011-2523': '9.8',
      'CVE-2017-15906': '8.8',
      'CVE-2020-15778': '8.8',
      'CVE-2021-44228': '10.0',
      'CVE-2022-22947': '9.8',
      '2011-2523': '9.8'
    };
    return cveScores[cve] || '7.5';
  }

  getReportDir() {
    return this.reportDir;
  }

  listReports() {
    try {
      const files = fs.readdirSync(this.reportDir)
        .filter(f => f.startsWith('report_') && f.endsWith('.md'))
        .map(f => ({
          name: f,
          path: path.join(this.reportDir, f),
          created: fs.statSync(path.join(this.reportDir, f)).birthtime
        }))
        .sort((a, b) => b.created - a.created);
      
      return files;
    } catch (e) {
      return [];
    }
  }

  generateScanSummaryReport(scanData) {
    const { target, scanId, goal, openPorts, vulnerabilities, goalSteps, status, startTime, endTime } = scanData;
    const duration = endTime && startTime ? ((endTime - startTime) / 1000).toFixed(1) : 'N/A';
    const timestamp = new Date().toISOString().replace('T', ' ').substring(0, 19);

    const critical = (vulnerabilities || []).filter(v => (v.severity || '').toLowerCase() === 'critical');
    const high = (vulnerabilities || []).filter(v => (v.severity || '').toLowerCase() === 'high');
    const medium = (vulnerabilities || []).filter(v => (v.severity || '').toLowerCase() === 'medium');
    const low = (vulnerabilities || []).filter(v => (v.severity || '').toLowerCase() === 'low');

    let md = `# Noexis Mimicry — Penetration Test Report\n\n`;
    md += `**Target:** ${target}\n`;
    md += `**Scan ID:** ${scanId}\n`;
    md += `**Goal:** ${goal}\n`;
    md += `**Date:** ${timestamp}\n`;
    md += `**Duration:** ${duration}s\n`;
    md += `**Status:** ${status}\n\n`;

    md += `## Executive Summary\n\n`;
    md += `| Metric | Value |\n|--------|-------|\n`;
    md += `| Open Ports | ${(openPorts || []).length} |\n`;
    md += `| Critical Findings | ${critical.length} |\n`;
    md += `| High Findings | ${high.length} |\n`;
    md += `| Medium Findings | ${medium.length} |\n`;
    md += `| Low Findings | ${low.length} |\n`;
    md += `| Total Vulnerabilities | ${(vulnerabilities || []).length} |\n\n`;

    if (openPorts && openPorts.length > 0) {
      md += `## Discovered Services\n\n`;
      md += `| Port | Service | Version |\n|------|---------|---------|\n`;
      for (const p of openPorts) {
        md += `| ${p.port} | ${p.service || 'unknown'} | ${p.version || 'N/A'} |\n`;
      }
      md += `\n`;
    }

    if (critical.length > 0) {
      md += `## Critical Vulnerabilities\n\n`;
      for (const v of critical) {
        md += `### ${v.name || v.id}\n`;
        md += `- **Severity:** Critical\n`;
        md += `- **Port:** ${v.port || 'N/A'}\n`;
        md += `- **CVE:** ${v.cve_id || 'N/A'}\n`;
        md += `- **Description:** ${v.description || 'See PoC'}\n`;
        if (v.exploit_url) md += `- **Exploit:** ${v.exploit_url}\n`;
        md += `\n`;
      }
    }

    if (high.length > 0) {
      md += `## High Vulnerabilities\n\n`;
      for (const v of high) {
        md += `### ${v.name || v.id}\n`;
        md += `- **Severity:** High\n`;
        md += `- **Port:** ${v.port || 'N/A'}\n`;
        md += `- **CVE:** ${v.cve_id || 'N/A'}\n\n`;
      }
    }

    if (goalSteps && goalSteps.length > 0) {
      md += `## Attack Chain Execution\n\n`;
      md += `| Step | Tool | Result |\n|------|------|--------|\n`;
      for (const gs of goalSteps) {
        const result = Array.isArray(gs.result) ? `${gs.result.length} finding(s)` : (gs.result?.error || 'completed');
        md += `| ${gs.step} | ${gs.step}Adapter | ${result} |\n`;
      }
      md += `\n`;
    }

    md += `## Recommendations\n\n`;
    if (critical.length > 0) md += `1. **URGENT:** Patch all critical vulnerabilities immediately\n`;
    if (high.length > 0) md += `2. **HIGH:** Address high-severity findings within 7 days\n`;
    if ((openPorts || []).length > 10) md += `3. **HARDENING:** Close unnecessary open ports\n`;
    md += `4. **MONITORING:** Implement continuous vulnerability scanning\n`;
    md += `5. **FIREWALL:** Review and tighten firewall rules\n\n`;

     md += `---\n*Generated by Noexis Mimicry v2.0*\n`;

    const reportPath = path.join(this.reportDir, `report_scan_${scanId}_${Date.now()}.md`);
    fs.mkdirSync(this.reportDir, { recursive: true });
    fs.writeFileSync(reportPath, md);
    return reportPath;
  }
}

export default ForensicReporter;