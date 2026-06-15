class VersionMapper {
  constructor(options = {}) {
    this.VERSION_SPECIFIC_MSF = {
      apache: {
        '2.4.49': { cve: 'CVE-2021-41773', severity: 'critical', module: 'exploit/multi/http/apache_mod_cgi' },
        '2.4.48': { cve: 'CVE-2021-42013', severity: 'critical', module: 'exploit/multi/http/apache_mod_cgi' },
        '2.4.0-2.4.38': { cve: 'CVE-2022-22720', severity: 'high', module: 'exploit/multi/http/apache_null_byte' },
        '2.2.*': { cve: 'CVE-2017-9798', severity: 'high', module: 'exploit/multi/http/apache_htranslate' },
        'default': { cve: 'CVE-2014-6271', severity: 'critical', module: 'exploit/multi/http/apache_mod_cgi_bash_env_exec' }
      },
      nginx: {
        '1.14.0-1.14.2': { cve: 'CVE-2017-2009', severity: 'high', module: 'exploit/linux/http/nginx_chunked' },
        '1.16.0-1.16.1': { cve: 'CVE-2019-9511', severity: 'high', module: 'exploit/linux/http/nginx_hashCollision' },
        '1.18.0': { cve: 'CVE-2021-23017', severity: 'critical', module: 'exploit/linux/http/nginx_proxy' },
        '1.20.0-1.20.2': { cve: 'CVE-2023-44487', severity: 'high', module: 'exploit/linux/http/nginx_h2' },
        'default': { cve: 'CVE-2013-2028', severity: 'high', module: 'exploit/linux/http/nginx_chunked_buff_overflow' }
      },
      openssh: {
        '8.0-8.9': { cve: 'CVE-2020-15778', severity: 'high', module: 'exploit/linux/ssh/openssh_8_3' },
        '7.0-7.9': { cve: 'CVE-2019-6109', severity: 'medium', module: 'exploit/linux/ssh/openssh_7_2' },
        '6.0-6.9': { cve: 'CVE-2016-8858', severity: 'medium', module: 'exploit/linux/ssh/openssh_6' },
        'default': { cve: 'CVE-2016-0777', severity: 'medium', module: 'exploit/linux/ssh/openssh_key_exchange' }
      },
      vsftpd: {
        '2.3.4': { cve: 'CVE-2011-2523', severity: 'critical', module: 'exploit/unix/ftp/vsftpd_234_backdoor' },
        '3.0.0-3.0.3': { cve: 'CVE-2011-2523', severity: 'critical', module: 'exploit/unix/ftp/vsftpd_234_backdoor' },
        'default': { cve: 'CVE-2011-2523', severity: 'high', module: 'exploit/unix/ftp/vsftpd_backdoor' }
      },
      mysql: {
        '8.0.0-8.0.30': { cve: 'CVE-2021-25957', severity: 'medium', module: 'exploit/linux/mysql/mysql_copy_func' },
        '5.7.0-5.7.37': { cve: 'CVE-2022-21306', severity: 'critical', module: 'exploit/linux/mysql/mysql_udf_payload' },
        'default': { cve: 'CVE-2016-6662', severity: 'critical', module: 'exploit/linux/mysql/mysql_start_up' }
      },
      postgresql: {
        '14.0-14.5': { cve: 'CVE-2022-2653', severity: 'high', module: 'exploit/linux/postgres/postgres_payload' },
        '13.0-13.7': { cve: 'CVE-2021-23222', severity: 'high', module: 'exploit/linux/postgres/postgres_escalate' },
        'default': { cve: 'CVE-2019-9193', severity: 'high', module: 'exploit/linux/postgres/postgres_copy_exec' }
      },
      smb: {
        '3.*': { cve: 'CVE-2017-0143', severity: 'critical', module: 'exploit/windows/smb/ms17_010_eternalblue' },
        '2.*': { cve: 'CVE-2017-0143', severity: 'critical', module: 'exploit/windows/smb/ms17_010_eternalblue' },
        'default': { cve: 'CVE-2017-0144', severity: 'critical', module: 'exploit/windows/smb/ms17_010_psexec' }
      },
      smtp: {
        'postfix': { cve: 'CVE-2020-8794', severity: 'medium', module: 'exploit/unix/smtp/postfix_lmtp_relay' },
        'exim': { cve: 'CVE-2020-28271', severity: 'high', module: 'exploit/unix/smtp/exim_string' },
        'default': { cve: 'CVE-2017-16932', severity: 'medium', module: 'exploit/unix/smtp/exim_base64' }
      },
      rdp: {
        'default': { cve: 'CVE-2019-0708', severity: 'critical', module: 'exploit/windows/rdp/cve_2019_0708_bluekeep' }
      }
    };

    this.VERSION_PATTERNS = {
      apache: [
        /Apache[\s/](\d+\.\d+\.\d+)/i,
        /Apache[\s/](\d+\.\d+)/i,
        /Server\s+at\s+Apache[\s/](\d+)/i,
        /Server: Apache[\s/]?(\d+)/i
      ],
      nginx: [
        /nginx[\s/](\d+\.\d+\.\d+)/i,
        /nginx[\s/](\d+\.\d+)/i,
        /Server:\s*nginx[\s/]?(\d+)/i,
        /nginx.*version:\s*(\d+)/i
      ],
      openssh: [
        /OpenSSH[\s_](\d+\.\d+[a-z]*)/i,
        /OpenSSH[\s_](\d+\.\d+)/i,
        /SSH-\d\.\d-OpenSSH[\s_]?(\d+)/i,
        /ssh[-\d.]+\sOpenSSH[\s_]?(\d+)/i
      ],
      vsftpd: [
        /vsFTPD[\s/]?(\d+\.\d+\.\d+)/i,
        /vsftpd[\s/]?(\d+\.\d+)/i,
        /220\s+\(vsFTPd\s+(\d+)/i,
        /230\s+OK.*vsftpd[\s/]?(\d+)/i
      ],
      proftpd: [
        /ProFTPD[\s/]?(\d+\.\d+\.\d+)/i,
        /ProFTPD[\s/]?(\d+\.\d+)/i,
        /Server:\s*ProFTPD[\s/]?(\d+)/i,
        /220\s+ProFTPD[\s/]?(\d+)/i
      ],
      mysql: [
        /MySQL[\s/]?(\d+\.\d+\.\d+)/i,
        /mysql\s+(\d+\.\d+\.\d+)/i,
        /Server\s+version:\s*\d+\.\d+\.\d+\s+MySQL/i,
        /MariaDB[\s/]?(\d+\.\d+\.\d+)/i
      ],
      postgresql: [
        /PostgreSQL[\s/]?(\d+\.\d+\.\d+)/i,
        /psql\s+\((\d+\.\d+)\)/i,
        /server\s+version:\s+(\d+\.\d+)/i,
        /(\d+\.\d+)\s+Type\s+.*help/i
      ],
      microsoft: [
        /Microsoft-IIS[\s/](\d+\.\d+)/i,
        /IIS[\s/](\d+)/i,
        /Server:\s*Microsoft-IIS[\s/]?(\d+)/i,
        /ASP\.NET\s+Version:[\s/]?(\d+)/i
      ],
      nodejs: [
        /Node\.js[\s/]?v(\d+\.\d+\.\d+)/i,
        /node\/v(\d+\.\d+\.\d+)/i,
        /Express[\s/]?(\d+\.\d+)/i,
        /Next\.js[\s/]?(\d+\.\d+)/i
      ],
      php: [
        /PHP[\s/]?(\d+\.\d+\.\d+)/i,
        /X-Powered-By:\s*PHP[\s/]?(\d+)/i,
        /php[\s-](\d+\.\d+)/i,
        /server\s+php[\s/]?(\d+)/i
      ],
      tomcat: [
        /Apache\s+Coyote[\s/]?(\d+\.\d+)/i,
        /Tomcat[\s/]?(\d+\.\d+\.\d+)/i,
        /Server\s+version:\s*Tomcat[\s/]?(\d+)/i,
        /Servlet\s+spec\s+version\s+\d+\.\d+.*Tomcat\s+(\d+)/i
      ],
      redis: [
        /Redis[\s/]?(\d+\.\d+\.\d+)/i,
        /#\s+Redis\s+version:\s+(\d+)/i,
        /redis_version:(\d+\.\d+\.\d+)/i,
        /Server:\s*Redis[\s/]?(\d+)/i
      ],
      mongodb: [
        /MongoDB[\s/]?(\d+\.\d+\.\d+)/i,
        /db\s+version:\s+v?(\d+\.\d+)/i,
        / Mongod.*v(\d+\.\d+\.\d+)/i,
        /Mongo\s+DB\s+(\d+)/i
      ],
      smb: [
        /SMB\d?\s*(\d+\.\d+)/i,
        /Samba\s+(\d+\.\d+)/i,
        /Windows\s+(\d+\.\d+)/i,
        /Microsoft Windows (\d+)/i
      ],
      ssh: [
        /SSH-\d\.\d-(\S+)/i,
        /(\S+)\s+SSH/i,
        /ssh\s+(\d+\.\d+[a-z]*)/i,
        /\[\S+\s+(\d+\.\d+)\]/i
      ],
      ftp: [
        /220[-]\s*(\S+)/i,
        /FTP\s+server\s+(\d+\.\d+)/i,
        /Server\s+version:\s*(\d+)/i,
        /220\s+(\S+)\s+FTP/i
      ],
      dns: [
        /BIND[\s/]?(\d+\.\d+\.\d+)/i,
        /named[\s/]?(\d+\.\d+)/i,
        /PowerDNS[\s/]?(\d+\.\d+)/i,
        /dnsmasq[\s/]?(\d+\.\d+)/i
      ],
      smtp: [
        /220[-]\s*(\S+)/i,
        /ESMTP\s+(\S+)/i,
        /Postfix\s+(\d+\.\d+)/i,
        /Exim\s+(\d+\.\d+)/i
      ],
      imap: [
        /IMAP[\s/]?(\d+\.\d+)/i,
        /Dovecot[\s/]?(\d+\.\d+)/i,
        /Courier[\s/]?(\d+\.\d+)/i,
        /Microsoft\s+Exchange\s+(\d+)/i
      ],
      pop3: [
        /POP3[\s/]?(\d+\.\d+)/i,
        /Dovecot[\s/]?(\d+\.\d+)/i,
        /Courier[\s/]?(\d+\.\d+)/i,
        /pop3\s+server\s+(\d+)/i
      ],
      rdp: [
        /\d+\.\d+\s+RDP/i,
        /Windows\s+Terminal\s+Services/i,
        /Microsoft\s+Remote\s+Desktop/i,
        /RDP\s+version:\s*(\d+)/i
      ],
      vnc: [
        /VNC[\s/]?(\d+\.\d+)/i,
        /RealVNC[\s/]?(\d+\.\d+)/i,
        / TightVNC\s+(\d+)/i,
        /UltraVNC[\s/]?(\d+)/i
      ]
    };

    this.serviceMap = {
      http: 'apache',
      https: 'apache',
      'http-proxy': 'apache',
      nginx: 'nginx',
      ssh: 'openssh',
      ftp: 'vsftpd',
      'ftp-data': 'vsftpd',
      mysql: 'mysql',
      postgresql: 'postgresql',
      'msrpc': 'microsoft',
      'microsoft-ds': 'microsoft',
      smb: 'smb',
      dns: 'dns',
      smtp: 'smtp',
      imap: 'imap',
      pop3: 'pop3',
      rdp: 'rdp',
      vnc: 'vnc'
    };

    this.cache = new Map();
    this.cacheTTL = options.cacheTTL || 300000;
  }

  detectService(banner, port) {
    if (!banner) return null;

    const lowerBanner = banner.toLowerCase();

    for (const [service, patterns] of Object.entries(this.VERSION_PATTERNS)) {
      for (const pattern of patterns) {
        if (pattern.test(lowerBanner)) {
          return service;
        }
      }
    }

    if (port) {
      return this.serviceMap[port] || null;
    }

    return null;
  }

  detectServiceFromPort(port, banner) {
    if (!port) return null;

    if (banner) {
      const detected = this.detectService(banner, port);
      if (detected) return detected;
    }

    return this.serviceMap[port] || null;
  }

  extractVersion(banner, service = null) {
    if (!banner) return null;

    const detectedService = service || this.detectService(banner);
    
    if (detectedService && this.VERSION_PATTERNS[detectedService]) {
      const patterns = this.VERSION_PATTERNS[detectedService];
      
      for (const pattern of patterns) {
        const match = banner.match(pattern);
        if (match && match[1]) {
          return {
            version: match[1],
            service: detectedService,
            pattern: pattern.source
          };
        }
      }
    }

    return null;
  }

  mapServiceToMsfModule(service) {
    const serviceToModule = {
      apache: {
        module: 'exploit/multi/http/apache_mod_cgi_bash_env_exec',
        port: 80,
        cve: 'CVE-2014-6271',
        severity: 'critical'
      },
      nginx: {
        module: 'exploit/linux/http/nginx_chunked_buff_overflow',
        port: 80,
        cve: 'CVE-2013-2028',
        severity: 'high'
      },
      openssh: {
        module: 'exploit/linux/ssh/openssh_key_exchange_addr_integer_overflow',
        port: 22,
        cve: 'CVE-2016-0777',
        severity: 'medium'
      },
      vsftpd: {
        module: 'exploit/unix/ftp/vsftpd_234_backdoor',
        port: 21,
        cve: 'CVE-2011-2523',
        severity: 'critical'
      },
      mysql: {
        module: 'exploit/windows/mysql/mysql_start_up',
        port: 3306,
        cve: 'CVE-2016-6662',
        severity: 'critical'
      },
      postgresql: {
        module: 'exploit/linux/postgres/postgres_copy_exec',
        port: 5432,
        cve: 'CVE-2019-9193',
        severity: 'high'
      },
      smb: {
        module: 'exploit/windows/smb/ms17_010_eternalblue',
        port: 445,
        cve: 'CVE-2017-0143',
        severity: 'critical'
      },
      rdp: {
        module: 'exploit/windows/rdp/cve_2019_0708_bluekeep',
        port: 3389,
        cve: 'CVE-2019-0708',
        severity: 'critical'
      },
      dns: {
        module: 'exploit/multi/dns/bind_tsig',
        port: 53,
        cve: 'CVE-2021-32625',
        severity: 'high'
      }
    };

    return serviceToModule[service] || null;
  }

  getVersionInfo(service, version) {
    const cacheKey = `${service}-${version}`;
    
    if (this.cache.has(cacheKey)) {
      const cached = this.cache.get(cacheKey);
      if (Date.now() - cached.timestamp < this.cacheTTL) {
        return cached.data;
      }
    }

    const moduleInfo = this.mapServiceToMsfModule(service);
    
    const result = {
      service,
      version,
      module: moduleInfo?.module || null,
      cve: moduleInfo?.cve || null,
      severity: moduleInfo?.severity || null,
      port: moduleInfo?.port || null
    };

    this.cache.set(cacheKey, { data: result, timestamp: Date.now() });
    return result;
  }

  getServicePatterns(service) {
    return this.VERSION_PATTERNS[service] || [];
  }

  getAllServices() {
    return Object.keys(this.VERSION_PATTERNS);
  }

  clearCache() {
    this.cache.clear();
  }

  isVersionInRange(version, rangeStr) {
    if (!version || !rangeStr) return false;

    const cleanVersion = version.replace(/^v/, '').trim();

    if (rangeStr.includes('-')) {
      const [minVer, maxVer] = rangeStr.split('-').map(v => v.trim());
      return this.compareVersionParts(cleanVersion, minVer, maxVer);
    }

    if (rangeStr.includes('*')) {
      const base = rangeStr.replace('*', '').trim();
      return cleanVersion.startsWith(base);
    }

    if (rangeStr.includes('.')) {
      return cleanVersion === rangeStr;
    }

    return cleanVersion === rangeStr;
  }

  compareVersionParts(version, minVer, maxVer) {
    const vParts = version.split('.').map(p => parseInt(p.replace(/\D.*/, ''), 10) || 0);
    const minParts = minVer.split('.').map(p => parseInt(p.replace(/\D.*/, ''), 10) || 0);
    const maxParts = maxVer.split('.').map(p => parseInt(p.replace(/\D.*/, ''), 10) || 0);

    const v = vParts[0] * 10000 + (vParts[1] || 0) * 100 + (vParts[2] || 0);
    const min = minParts[0] * 10000 + (minParts[1] || 0) * 100 + (minParts[2] || 0);
    const max = maxParts[0] * 10000 + (maxParts[1] || 0) * 100 + (maxParts[2] || 0);

    return v >= min && v <= max;
  }

  findVersionSpecificModule(service, version) {
    if (!service || !version) return this.mapServiceToMsfModule(service);

    const versionMap = this.VERSION_SPECIFIC_MSF[service];
    if (!versionMap) return this.mapServiceToMsfModule(service);

    for (const [versionKey, moduleInfo] of Object.entries(versionMap)) {
      if (versionKey === 'default') continue;

      const isMatch = this.isVersionInRange(version, versionKey);
      if (isMatch) {
        return {
          ...moduleInfo,
          matchedVersion: versionKey
        };
      }
    }

    return {
      ...versionMap.default,
      matchedVersion: 'default'
    };
  }
}

class VersionManager {
  constructor() {
    this.cache = new Map();
  }

  parseVersion(versionStr) {
    if (!versionStr) return null;

    const clean = versionStr.replace(/^v/, '').trim();
    const parts = clean.split('.').map(p => {
      const num = parseInt(p.replace(/\D.*/, ''), 10);
      return isNaN(num) ? 0 : num;
    });

    return {
      major: parts[0] || 0,
      minor: parts[1] || 0,
      patch: parts[2] || 0,
      raw: clean
    };
  }

  compareVersions(v1, operator, v2) {
    const p1 = this.parseVersion(v1);
    const p2 = this.parseVersion(v2);

    if (!p1 || !p2) return false;

    const parts = ['major', 'minor', 'patch'];
    for (const part of parts) {
      const val1 = p1[part];
      const val2 = p2[part];

      if (operator === '>' && val1 > val2) return true;
      if (operator === '<' && val1 < val2) return true;
      if (operator === '>=' && val1 >= val2) return true;
      if (operator === '<=' && val1 <= val2) return true;
      if (operator === '==' && val1 === val2) return true;
      if (operator === '!=' && val1 !== val2) return true;

      if (val1 !== val2) return false;
    }

    return operator === '>=' || operator === '<=' || operator === '==';
  }

  isVersionInRange(version, rangeStr) {
    if (rangeStr.includes('-')) {
      const [minVer, maxVer] = rangeStr.split('-').map(v => v.trim());
      return this.compareVersions(version, '>=', minVer) && this.compareVersions(version, '<=', maxVer);
    }

    if (rangeStr.includes('*')) {
      const base = rangeStr.replace('*', '').trim();
      return version.startsWith(base);
    }

    return this.compareVersions(version, '==', rangeStr);
  }

  getModuleForVersion(service, version) {
    const mapper = new VersionMapper();
    return mapper.findVersionSpecificModule(service, version);
  }
}

export { VersionMapper, VersionManager };