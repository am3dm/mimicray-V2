/**
 * BruteEngine v2.0 — thin wrapper that delegates credential assessment to
 * the HydraAdapter via the adapter registry.
 *
 * Historical: this file had port-based test implementations (SSH/VNC/MySQL/Telnet)
 * using raw sockets. That path was Node.js single-threaded brute-force — not
 * production-quality. The v2.0 architecture replaces it with THC-Hydra,
 * a battle-tested parallel brute-force engine, accessed via HydraAdapter.
 *
 * This class remains as a compatibility shim for older call sites (e.g.
 * brute-force fallback in Exploit flow). The real work is done by Hydra.
 */
import { createAdapter } from '../adapters/registry/index.js';

export class BruteEngine {
  constructor(options = {}) {
    this.maxAttempts  = options.maxAttempts    || 10;
    this.timeout      = options.timeout        || 5000;
    this.results      = [];
  }

  getServiceType(port) {
    return { 21:'ftp', 22:'ssh', 23:'telnet', 3306:'mysql', 5432:'postgres',
      5900:'vnc' }[port] || null;
  }

  /**
   * Brute-force a single target/port via HydraAdapter.
    * This is the primary integration point with the v2.0 adapter pipeline.
   */
   async assess(target, port) {
    const svc = this.getServiceType(port);
    if (!svc) {
      console.log(`[BruteEngine] Unknown service on port ${port}`);
      return { success: false };
    }

    console.log(`[BruteEngine] Delegating to HydraAdapter for ${svc}:${target}:${port}`);

    try {
      const adapter = createAdapter('hydra', {});
      const result  = await adapter.execute({
        target, port: Number(port), service: svc,
        options: { protocol: svc }
      });

      const creds = result.vulnerabilities?.find(v => v.credential);
      return {
        success:  result.success,
        service:  svc,
        user:     creds?.credential?.split(':')[0] || null,
        password: creds?.credential?.split(':')[1] || null
      };
    } catch (err) {
      console.log(`[BruteEngine] HydraAdapter error: ${err.message}`);
      return { success: false };
    }
  }

  /**
   * Brute-force multiple ports sequentially.
   */
   async assessAll(target, ports) {
    const results = [];
    for (const port of ports) {
      const r = await this.assess(target, port);
      if (r.success) results.push(r);
    }
    return results;
  }

  // ── Legacy fallbacks (non-Hydra path, kept for compatibility) ────────────
   // These use the same raw-socket patterns as v1.0 and are only reached
  // when Hydra is not installed. They do NOT write to the database.

  async testVNC(target, port = 5900) {
    const { Socket } = await import('net');
    return new Promise(resolve => {
      const socket = new Socket();
      socket.setTimeout(3000);
      socket.connect(port, target, () => { socket.destroy(); resolve({ success: true, service: 'vnc' }); });
      socket.on('error',  () => resolve({ success: false, service: 'vnc' }));
      socket.on('timeout',()=>{ socket.destroy(); resolve({ success: false, service: 'vnc' }); });
    });
  }

  async testSSH(target, port = 22) {
    const { Socket } = await import('net');
    return new Promise(resolve => {
      const socket = new Socket();
      socket.setTimeout(3000);
      socket.connect(port, target, () => {
        let banner = '';
        socket.on('data', d => { banner += d.toString(); if (banner.includes('SSH')) { socket.destroy(); resolve({ success: true, service: 'ssh' }); } });
        setTimeout(() => { socket.destroy(); resolve({ success: banner.length > 0, service: 'ssh' }); }, 1000);
      });
      socket.on('error',  () => resolve({ success: false, service: 'ssh' }));
      socket.on('timeout',()=>{ socket.destroy(); resolve({ success: false, service: 'ssh' }); });
    });
  }

  async testMySQL(target, port = 3306) {
    const { Socket } = await import('net');
    return new Promise(resolve => {
      const socket = new Socket();
      socket.setTimeout(3000);
      socket.connect(port, target, () => { socket.destroy(); resolve({ success: true, service: 'mysql' }); });
      socket.on('error',  () => resolve({ success: false, service: 'mysql' }));
      socket.on('timeout',()=>{ socket.destroy(); resolve({ success: false, service: 'mysql' }); });
    });
  }

  async testTelnet(target, port = 23) {
    const { Socket } = await import('net');
    return new Promise(resolve => {
      const socket = new Socket();
      let response = '';
      socket.setTimeout(3000);
      socket.connect(port, target, () => {});
      socket.on('data', d => { response += d.toString(); });
      socket.on('close', () => {
        const ok = /login/i.test(response);
        resolve({ success: ok, service: 'telnet' });
      });
      socket.on('error',  () => resolve({ success: false, service: 'telnet' }));
      socket.on('timeout',()=>{ socket.destroy(); resolve({ success: false, service: 'telnet' }); });
    });
  }
}

export default BruteEngine;
