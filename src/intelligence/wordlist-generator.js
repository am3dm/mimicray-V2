/**
 * WordlistGenerator — OSINT AI-powered targeted wordlist builder.
 *
 * Generates ~100-200 tailored passwords from:
 *   company name, domain, discovered services, employee names
 *
 * Mutation rules:
 *   CompanyName → CompanyName123, CompanyName2024, CompanyName!
 *   season + year → Summer2024, Winter2025
 *   char swap → a→@, e→3, i→1, o→0
 */
class WordlistGenerator {
  constructor(options = {}) {
    this.maxEntries = options.maxEntries || 200;
    this.userWordlists = options.userWordlists || [];
  }

  /**
   * Generate a wordlist file from target intelligence.
   * @param {{ company?: string, domain?: string, services?: string[], employees?: string[], keywords?: string[] }} info
   * @returns {Promise<{ path: string, entries: string[] }>}
   */
  async generateWordlist(info = {}) {
    const entries = new Set();

    const company = info.company || '';
    const domain = info.domain || '';
    const services = info.services || [];
    const employees = info.employees || [];
    const keywords = info.keywords || [];

    // Base dictionary
    this._addPatterns(entries, company, [
      company => `${company}123`, company => `${company}2024`, company => `${company}2025`,
      company => `${company}!`, company => `${company}#`, company => `${company}@`,
      company => company.toLowerCase(), company => company.toUpperCase()
    ]);

    this._addPatterns(entries, domain.replace(/\.[^.]+$/, ''), [
      d => `${d}123`, d => `${d}!`, d => d.toLowerCase()
    ]);

    // Seasons + years
    const seasons = ['Spring', 'Summer', 'Autumn', 'Winter', 'Fall'];
    const years = ['2023', '2024', '2025', '2026'];
    for (const s of seasons) {
      for (const y of years) {
        entries.add(`${s}${y}`);
        entries.add(`${s.toLowerCase()}${y}`);
      }
    }

    // Employee name derivations
    for (const emp of employees.slice(0, 20)) {
      const parts = emp.trim().toLowerCase().split(/\s+/);
      if (parts.length >= 2) {
        const [first, last] = parts;
        for (const suffix of ['123', '2024', '!', '']) {
          entries.add(`${first}${last}${suffix}`);
          entries.add(`${last}${first}${suffix}`);
          if (first && last[0] && last) entries.add(`${first}${last[0]}${suffix}`);
        }
      }
    }

    // Service-based keywords
    for (const svc of services) {
      entries.add(svc);
      entries.add(`${svc}admin`);
      entries.add(`admin${svc}`);
      for (const ch of [['a', '@'], ['e', '3'], ['i', '1'], ['o', '0']]) {
        const mutated = svc.replace(new RegExp(ch[0], 'gi'), ch[1]);
        if (mutated !== svc) entries.add(mutated);
      }
    }

    // Domain-based
    if (domain) {
      entries.add(domain);
      entries.add(domain.replace('.', '_'));
    }

    // Keywords mutations
    for (const kw of keywords) {
      for (const suffix of ['1', '12', '123', '!', '01']) {
        entries.add(`${kw.toLowerCase()}${suffix}`);
      }
    }

    // Common additions
    const common = ['admin', 'root', 'test', 'test123', 'welcome', 'password', 'manage'];
    for (const c of common) entries.add(c);

    // Cap at maxEntries
    const resultArr = Array.from(entries).slice(0, this.maxEntries);

    // Write to temp file
    const outPath = `/tmp/mimicry-wordlist-${Date.now()}.txt`;
    const { writeFileSync } = await import('fs');
    writeFileSync(outPath, resultArr.join('\n'), 'utf8');

    return { path: outPath, entries: resultArr };
  }

  _addPatterns(entries, seed, generators) {
    for (const fn of generators) {
      try { const v = fn(seed); if (v) entries.add(v); } catch {}
    }
  }
}

export default WordlistGenerator;
