/** @type {import('node:test')} */
import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import WordlistGenerator from '../../src/intelligence/wordlist-generator.js';

describe('WordlistGenerator — dynamic OSINT target wordlists', () => {
  let wgen;

  before(() => { wgen = new WordlistGenerator({ maxEntries: 100 }); });
  after(async () => {
    // no temp dirs to clean up — written inside /tmp and overwritten each run
  });

  it('returns path and non-empty entries array', async () => {
    const result = await wgen.generateWordlist({});
    assert.ok(result.path, 'should have a file path');
    assert.ok(result.entries.length > 0, 'should have at least one entry');
    assert.ok(result.entries.length <= 100, 'should respect maxEntries');
  });

  it('incorporates company name mutations', async () => {
    const result = await wgen.generateWordlist({ company: 'AcmeCorp' });
    assert.ok(result.entries.some(e => e.includes('AcmeCorp')), 'should contain company name mutations');
  });

  it('incorporates employee name derivations', async () => {
    const result = await wgen.generateWordlist({ employees: ['John Doe'] });
    const hasDerivation = result.entries.some(e => e.toLowerCase().includes('johndoe') || e.toLowerCase().includes('doejohn'));
    assert.ok(hasDerivation, 'should generate name derivations');
  });

  it('incorporates season + year combinations', async () => {
    const result = await wgen.generateWordlist({});
    const hasSeason = result.entries.some(e => /^[A-Z][a-z]+\d{4}$/.test(e));
    assert.ok(hasSeason, 'should produce SeasonYYYY entries');
  });

  it('incorporates service keyword mutations', async () => {
    const result = await wgen.generateWordlist({ services: ['nginx', 'openSSH'] });
    assert.ok(result.entries.some(e => e === 'nginx' || e === 'openSSH'), 'should include raw services');
  });

  it('writes output file readable on disk', async () => {
    const result = await wgen.generateWordlist({ company: 'TestCo' });
    const content = readFileSync(result.path, 'utf8');
    const lines = content.split('\n').filter(l => l.trim().length > 0);
    assert.ok(lines.length >= result.entries.length, 'file should have at least as many non-empty lines as entries reported');
    assert.ok(lines.length > 0, 'file must not be empty');
  });
});
