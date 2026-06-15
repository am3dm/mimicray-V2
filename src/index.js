import { execSync } from 'child_process';
import ShadowScanner from './scanner/shadow.js';
import ScanDatabase from './database/index.js';
import { GoalEngine } from './orchestrator/goal.js';
import { ExpertReviewer } from './orchestrator/expert-review.js';
import logger from './utils/logger.js';
import inquirer from 'inquirer';

const goalEngine = new GoalEngine();

async function showInteractiveMenu() {
  console.clear();
  console.log('');
  logger.infoColored('Mimicry', 'Noexis Mimicry v2.0');
  console.log('');
  console.log('  ┌─────────────────────────────────────────────┐');
    console.log('  │  Noexis Mimicry v2.0 — Security Assessment  │');
  console.log('  └─────────────────────────────────────────────┘');
  console.log('');
  console.log('  Autonomous Pentesting Framework');
  console.log('');
  
  while (true) {
    const { action } = await inquirer.prompt([
      {
        type: 'list',
        name: 'action',
        message: 'Select Operation:',
        choices: [
          { name: '🎯 Scan - فحص الهدف', value: 'scan' },
          { name: '📋 List - عرض الفحوصات', value: 'list' },
          { name: '📊 Stats - الإحصائيات', value: 'stats' },
          { name: '🚩 Goals - الأهداف المتاحة', value: 'goals' },
          { name: '❓ Help - المساعدة', value: 'help' },
          new inquirer.Separator(),
          { name: '🚪 Exit - الخروج', value: 'exit' }
        ],
        pageSize: 10
      }
    ]);

    if (action === 'exit') {
      console.log('');
      logger.info('Terminating Mimicry Engine... Session Closed.');
      process.exit(0);
    }

    if (action === 'scan') {
      await handleInteractiveScan();
    } else if (action === 'list') {
      handleList();
    } else if (action === 'stats') {
      handleStats();
    } else if (action === 'goals') {
      handleGoals();
    } else if (action === 'help') {
      showHelp();
    }

    await inquirer.prompt([{
      type: 'input',
      name: 'continue',
      message: '\nPress Enter to return to menu...'
    }]);
  }
}

async function handleInteractiveScan() {
  const answers = await inquirer.prompt([
    {
      type: 'input',
      name: 'target',
      message: 'Enter Target IP (e.g., 192.168.1.1):',
      validate: (input) => input.length > 0 || 'Target is required'
    },
    {
      type: 'input',
      name: 'ports',
      message: 'Ports (e.g., 1-1000 or 22,80,443) [default: common]:',
      default: ''
    },
    {
      type: 'list',
      name: 'goal',
      message: 'Scan Goal:',
      choices: [
        { name: 'Discover - Port discovery', value: 'discover' },
        { name: 'Vulnerability - Vulnerability assessment', value: 'vulnerability' },
        { name: 'Web Deep - Web application assessment', value: 'web_deep' },
        { name: 'Infrastructure - Infrastructure review', value: 'infrastructure' },
        { name: 'AD Assessment - Active Directory review', value: 'ad_assess' },
        { name: 'Cloud Assessment - Cloud & container review', value: 'cloud_assess' },
        { name: 'Exploit Verification - Controlled exploit testing', value: 'exploit' },
        { name: 'Full - Complete assessment', value: 'full' }
      ]
    },
    {
      type: 'input',
      name: 'workers',
      message: 'Workers [default: 4]:',
      default: '4',
      validate: (input) => !isNaN(input) || 'Must be a number'
    },
    {
      type: 'input',
      name: 'lambda',
      message: 'Stealth level (lambda) [default: 5]:',
      default: '5',
      validate: (input) => !isNaN(input) || 'Must be a number'
    }
  ]);

  const args = [];
  if (answers.ports) args.push(`--ports=${answers.ports}`);
  args.push(`--goal=${answers.goal}`);
  args.push(`--workers=${answers.workers}`);
  args.push(`--lambda=${answers.lambda}`);

  await handleScan([answers.target, ...args]);
}

function showHelp() {
  console.log('\n  Mimicry v2.0 — Noexis Security Assessment Framework\n');
  console.log('  Usage: mimicry <command> [target]\n');
  console.log('  Commands:');
  console.log('    scan <target>    - Run security assessment');
  console.log('    list             - List previous scans');
  console.log('    stats            - Show statistics');
  console.log('    goals            - Show available assessment goals');
  console.log('    help             - Show this help');
  console.log('\n  Options:');
  console.log('    --ports=<list>   - Port list or range');
  console.log('    --goal=<goal>    - Assessment goal');
  console.log('    --workers=<n>    - Number of workers');
  console.log('    --lambda=<n>     - Stealth level (jitter)');
  console.log('    --expert-mode    - Enable expert review');
  console.log('');
}

async function main() {
  // Ensure root privileges for scanning operations
  if (process.getuid && process.getuid() !== 0) {
    console.log('\n[!] Root privileges required for scanning. Requesting sudo...\n');
    try {
      const nodeArgs = process.argv.slice(1);
      execSync(`sudo node ${nodeArgs.join(' ')}`, { stdio: 'inherit' });
      process.exit(0);
    } catch {
      logger.warningColored('Main', 'Running without root — some features (SYN scan, OS detection) may be limited');
    }
  }

  const args = process.argv.slice(2);
  
  if (args.includes('-h') || args.includes('--help')) {
    showHelp();
    return;
  }
  
  if (args.length === 0) {
    await showInteractiveMenu();
    return;
  }

  const command = args[0];

  switch (command) {
    case 'scan':
      await handleScan(args.slice(1));
      break;
    case 'list':
      handleList();
      break;
    case 'stats':
      handleStats();
      break;
    case 'goals':
      handleGoals();
      break;
    case 'help':
      showHelp();
      break;
    default:
      logger.warningColored('Main', `Unknown command: ${command}. Use -h for help.`);
  }
}

async function handleScan(args) {
  let target = null;
  const options = {
    ports: null,
    workers: 4,
    lambda: 5,
    goal: 'discover',
    expertMode: false,
    lhost: null
  };

  for (const arg of args) {
    if (arg.startsWith('--')) {
      const [key, value] = arg.slice(2).split('=');
      
      switch (key) {
         case 'ports':
          options.ports = value;
          break;
        case 'workers':
          options.workers = parseInt(value);
          break;
        case 'lambda':
          options.lambda = parseInt(value);
          break;
        case 'goal':
          options.goal = value;
          break;
        case 'lhost':
          options.lhost = value;
          break;
        case 'goal':
          options.goal = value;
          break;
        case 'expert-mode':
          options.expertMode = true;
          break;
      }
    } else if (!target) {
      target = arg;
    }
  }

  if (!target) {
    logger.warningColored('Main', 'Target is required');
    process.exit(1);
  }

  if (!goalEngine.validateGoal(options.goal)) {
     logger.warningColored('Main', `Invalid goal "${options.goal}". Use --goal=discover|vulnerability|web_deep|infrastructure|ad_assess|cloud_assess|exploit|full`);
    process.exit(1);
  }

  const goalDecomposition = goalEngine.decomposeGoal(options.goal);
  logger.infoColored('Goal', `Selected: ${goalDecomposition.goalName}`);
  logger.infoColored('Goal', `Steps: ${goalDecomposition.steps.map(s => s.name).join(' → ')}`);

  const scanner = new ShadowScanner({
    workers: options.workers,
    lambda: options.lambda,
    goal: options.goal,
    goalDecomposition,
    lhost: options.lhost,
    timeout: 4000
  });

  await scanner.initialize();

   const ports = options.ports || "21,22,23,25,53,80,110,135,139,143,443,445,3306,3389,5432,5900,8080,8443";

  const result = await scanner.scan(target, ports, {
    goal: options.goal,
    goalDecomposition
  });
  
  console.log('\n');
  logger.successColored('Main', 'Scan completed successfully');
  logger.infoColored('Main', `Scan ID: ${result.scanId}`);

  if (options.expertMode) {
    console.log('\n');
    logger.infoColored('Expert', 'Running CISSP-level review...');
    
    const expertReviewer = new ExpertReviewer();
    const db = new ScanDatabase();
    
    const scanRecord = db.getScan(result.scanId);
    const vulnerabilities = db.getVulnerabilities(result.scanId);
    
    const scanData = {
      target,
      totalPorts: ports.length,
      openPorts: result.openPorts,
      duration: Date.now() - (result.startTime || Date.now()),
      vulnerabilities
    };
    
    const review = await expertReviewer.review(scanData);
    
    console.log('\n');
    console.log('═══════════════════════════════════════════════════════════════');
    console.log('                    EXPERT SECURITY REVIEW                     ');
    console.log('═══════════════════════════════════════════════════════════════');
    console.log(`  Risk Level: ${review.riskLevel}`);
    console.log(`  Risk Rating: ${review.overallRiskRating}/10`);
    console.log(`  Executive Summary: ${review.executiveSummary}`);
    console.log('');
    console.log('  Critical Findings:');
    for (const finding of review.criticalFindings || []) {
      console.log(`    [${finding.severity}] ${finding.id} (CVSS: ${finding.cvss})`);
      console.log(`      Impact: ${finding.impact}`);
    }
    console.log('');
    console.log('  Remediation:');
    for (const rem of review.remediation || []) {
      console.log(`    P${rem.priority}: ${rem.finding} - ${rem.action} (${rem.timeline})`);
    }
    console.log('');
    console.log('  Compliance Impact:');
    console.log(`    PCI-DSS: ${review.complianceImpact?.pcidDss || 'N/A'}`);
    console.log(`    HIPAA: ${review.complianceImpact?.hipaa || 'N/A'}`);
    console.log(`    GDPR: ${review.complianceImpact?.gdpr || 'N/A'}`);
    console.log('═══════════════════════════════════════════════════════════════');
    
    db.close();
  }
  
  scanner.close();
  process.exit(0);
}

function handleList() {
  const db = new ScanDatabase();
  const scans = db.getAllScans();
  
  if (scans.length === 0) {
    logger.warning('No scans found');
    return;
  }

  console.log('\n  Recent Scans');
  console.log('  ' + '='.repeat(60));
  
  for (const scan of scans) {
    const date = new Date(scan.created_at).toLocaleString();
    console.log(`  ID: ${scan.id} | ${scan.target}`);
    console.log(`  Status: ${scan.status} | Open: ${scan.open_ports}/${scan.total_ports}`);
    console.log(`  Date: ${date}`);
    console.log('  ' + '-'.repeat(60));
  }
  
  db.close();
}

function handleStats() {
  const db = new ScanDatabase();
  const stats = db.getStats();
  
  console.log('\n  Scanner Statistics');
  console.log('  ' + '='.repeat(40));
  console.log(`  Total Scans: ${stats.scans.total_scans}`);
  console.log(`  Completed: ${stats.scans.completed}`);
  console.log(`  Total Open Ports Found: ${stats.scans.total_open_ports}`);
  console.log('  ' + '='.repeat(40));
  
  if (stats.topTargets.length > 0) {
    console.log('\n  Most Scanned Targets:');
    for (const target of stats.topTargets) {
      console.log(`    ${target.target}: ${target.scan_count} scans, ${target.open_ports} open ports`);
    }
  }
  
  db.close();
}

function handleGoals() {
  const goals = goalEngine.getAvailableGoals();
  
  console.log('\n  Available Scan Goals');
  console.log('  ' + '='.repeat(50));
  
  for (const goal of goals) {
    console.log(`  ${goal.id.padEnd(15)} - ${goal.name}`);
    console.log(`  ${''.padEnd(15)}   ${goal.description}`);
    console.log('  ' + '-'.repeat(50));
  }
}

main().catch(console.error);