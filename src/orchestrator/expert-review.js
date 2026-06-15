import axios from 'axios';
import { AIOrchestrator } from '../orchestrator/ai.js';
import logger from '../utils/logger.js';

export class ExpertReviewer {
  constructor(options = {}) {
    this.aiOrchestrator = options.aiOrchestrator || new AIOrchestrator();
    this.strictMode = options.strictMode !== false;
    this.includeRemediation = options.includeRemediation !== false;
  }

  async review(scanData, options = {}) {
    logger.infoColored('Expert', 'Starting CISSP-level review...');

    const prompt = this.buildExpertPrompt(scanData, options);
    
    if (this.aiOrchestrator.enabled) {
      try {
        const response = await this.aiOrchestrator.callGemini(prompt);
        return this.parseExpertReview(response, scanData);
      } catch (error) {
        logger.warningColored('Expert', `AI review failed: ${error.message}`);
        return this.generateFallbackReview(scanData);
      }
    }

    return this.generateFallbackReview(scanData);
  }

  buildExpertPrompt(scanData, options) {
    const vulnerabilities = scanData.vulnerabilities || [];
    const openPorts = scanData.openPorts || [];
    
    return `You are a CISSP-certified security expert conducting a professional penetration test evaluation.

Evaluate the following scan data with strict security standards:

TARGET: ${scanData.target}
SCAN DURATION: ${scanData.duration || 'unknown'}ms
TOTAL PORTS SCANNED: ${scanData.totalPorts || 0}
OPEN PORTS: ${openPorts.map(p => p.port).join(', ') || 'none'}

VULNERABILITIES FOUND: ${vulnerabilities.length}
${vulnerabilities.map(v => `[${v.severity}] ${v.id || v.cve_id} - ${v.description || v.vulnerability} (CVSS: ${v.score || 'N/A'})`).join('\n')}

Provide your analysis in JSON format:
{
  "overallRiskRating": 0-10,
  "riskLevel": "CRITICAL|HIGH|MEDIUM|LOW|MINIMAL",
  "executiveSummary": "2-3 sentence summary",
  "criticalFindings": [
    {
      "id": "CVE-XXXX-XXXX",
      "severity": "CRITICAL",
      "impact": "What happens if exploited",
      " likelihood": "HIGH|MEDIUM|LOW",
      "cvss": number
    }
  ],
  "remediation": [
    {
      "priority": 1-5,
      "finding": "CVE or issue",
      "action": "What to do",
      "timeline": "immediate|short|medium|long"
    }
  ],
  "complianceImpact": {
    "pciDss": "PASS|WARNING|FAIL",
    "hipaa": "PASS|WARNING|FAIL",
    "gdpr": "PASS|WARNING|FAIL"
  },
  "toolsUsed": ["List of effective tools"],
  "scanQuality": {
    "coverage": "good|adequate|poor",
    "falsePositives": "none|low|medium|high",
    "recommendations": "any improvements"
  }
}`;
  }

  parseExpertReview(response, scanData) {
    try {
      const jsonMatch = response.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        const review = JSON.parse(jsonMatch[0]);
        return {
          ...review,
          scanData: {
            target: scanData.target,
            openPorts: scanData.openPorts?.length || 0,
            vulnerabilities: scanData.vulnerabilities?.length || 0
          },
          generatedAt: new Date().toISOString(),
          reviewerType: 'CISSP AI Assistant'
        };
      }
    } catch (error) {
      logger.warningColored('Expert', 'Failed to parse review response');
    }

    return this.generateFallbackReview(scanData);
  }

  generateFallbackReview(scanData) {
    const vulnerabilities = scanData.vulnerabilities || [];
    
    const criticalCount = vulnerabilities.filter(v => 
      v.severity === 'CRITICAL' || v.severity === 'critical'
    ).length;
    
    const highCount = vulnerabilities.filter(v => 
      v.severity === 'HIGH' || v.severity === 'high'
    ).length;

    const riskRating = criticalCount * 10 + highCount * 7;
    const riskLevel = riskRating >= 70 ? 'CRITICAL' : 
                     riskRating >= 40 ? 'HIGH' : 
                     riskRating >= 20 ? 'MEDIUM' : 
                     riskRating >= 5 ? 'LOW' : 'MINIMAL';

    return {
      overallRiskRating: Math.min(riskRating / 10, 10),
      riskLevel,
      executiveSummary: this.generateExecutiveSummary(scanData, riskLevel),
      criticalFindings: vulnerabilities
        .filter(v => v.severity === 'CRITICAL' || v.severity === 'critical')
        .slice(0, 5)
        .map(v => ({
          id: v.id || v.cve_id,
          severity: v.severity,
          impact: 'Potential remote code execution or data exfiltration',
          likelihood: v.score >= 8 ? 'HIGH' : 'MEDIUM',
          cvss: v.score || 0
        })),
      remediation: this.generateRemediation(vulnerabilities),
      complianceImpact: {
        pcidDss: criticalCount > 0 ? 'FAIL' : highCount > 0 ? 'WARNING' : 'PASS',
        hipaa: criticalCount > 0 ? 'FAIL' : 'PASS',
        gdpr: criticalCount > 0 ? 'FAIL' : 'PASS'
      },
      toolsUsed: ['tcp_syn', 'banner_grabber', 'nvd_lookup', 'exploit_search'],
      scanQuality: {
        coverage: 'adequate',
        falsePositives: vulnerabilities.length > 10 ? 'medium' : 'low',
        recommendations: 'Consider additional vulnerability validation'
      },
      scanData: {
        target: scanData.target,
        openPorts: scanData.openPorts?.length || 0,
        vulnerabilities: vulnerabilities.length
      },
      generatedAt: new Date().toISOString(),
      reviewerType: 'Automated Security Analysis'
    };
  }

  generateExecutiveSummary(scanData, riskLevel) {
    const vulnCount = scanData.vulnerabilities?.length || 0;
    const openCount = scanData.openPorts?.length || 0;
    
    return `Scan of ${scanData.target} identified ${openCount} open ports with ${vulnCount} potential vulnerabilities. Risk level is ${riskLevel}. Immediate action recommended for critical findings.`;
  }

  generateRemediation(vulnerabilities) {
    const remediation = [];
    let priority = 1;

    const criticals = vulnerabilities.filter(v => v.severity === 'CRITICAL' || v.severity === 'critical');
    for (const v of criticals) {
      remediation.push({
        priority: priority++,
        finding: v.id || v.cve_id,
        action: 'Apply security patch or implement compensating controls immediately',
        timeline: 'immediate'
      });
    }

    const highs = vulnerabilities.filter(v => v.severity === 'HIGH' || v.severity === 'high');
    for (const v of highs) {
      remediation.push({
        priority: priority++,
        finding: v.id || v.cve_id,
        action: 'Schedule security update within 7 days',
        timeline: 'short'
      });
    }

    if (remediation.length === 0) {
      remediation.push({
        priority: 1,
        finding: 'General hardening',
        action: 'Continue regular security monitoring and patch management',
        timeline: 'medium'
      });
    }

    return remediation;
  }

  async compareScans(scan1, scan2) {
    const review1 = await this.review(scan1);
    const review2 = await this.review(scan2);

    return {
      scan1: {
        target: scan1.target,
        riskLevel: review1.riskLevel,
        riskRating: review1.overallRiskRating
      },
      scan2: {
        target: scan2.target,
        riskLevel: review2.riskLevel,
        riskRating: review2.overallRiskRating
      },
      comparison: {
        improved: review2.overallRiskRating < review1.overallRiskRating,
        delta: review1.overallRiskRating - review2.overallRiskRating
      }
    };
  }
}

export default ExpertReviewer;