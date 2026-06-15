const COLORS = {
  reset: '\x1b[0m',
  bright: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  white: '\x1b[37m',
  gray: '\x1b[90m'
};

const PREFIXES = {
  SUCCESS: '✓',
  WARNING: '⚠',
  ALERT: '✖',
  INFO: '●',
  DEBUG: '◆'
};

function success(message) {
  console.log(`${COLORS.green}${COLORS.bright}${PREFIXES.SUCCESS}${COLORS.reset} ${COLORS.green}${message}${COLORS.reset}`);
}

function warning(message) {
  console.log(`${COLORS.yellow}${PREFIXES.WARNING}${COLORS.reset} ${COLORS.yellow}${message}${COLORS.reset}`);
}

function alert(message) {
  console.log(`${COLORS.red}${COLORS.bright}${PREFIXES.ALERT}${COLORS.reset} ${COLORS.red}${COLORS.bright}${message}${COLORS.reset}`);
}

function info(message) {
  console.log(`${COLORS.blue}${PREFIXES.INFO}${COLORS.reset} ${COLORS.gray}${message}${COLORS.reset}`);
}

function debug(message) {
  console.log(`${COLORS.dim}${PREFIXES.DEBUG} ${message}${COLORS.reset}`);
}

function infoColored(tag, message) {
  console.log(`${COLORS.cyan}[${tag}]${COLORS.reset} ${message}`);
}

function successColored(tag, message) {
  console.log(`${COLORS.green}[${tag}]${COLORS.reset} ${message}`);
}

function warningColored(tag, message) {
  console.log(`${COLORS.yellow}[${tag}]${COLORS.reset} ${message}`);
}

function alertColored(tag, message) {
  console.log(`${COLORS.red}${COLORS.bright}[${tag}]${COLORS.reset} ${COLORS.red}${message}${COLORS.reset}`);
}

export default {
  success,
  warning,
  alert,
  info,
  debug,
  infoColored,
  successColored,
  warningColored,
  alertColored,
  COLORS,
  PREFIXES
};