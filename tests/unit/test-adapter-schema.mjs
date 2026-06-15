/** @type {import('node:test')} */
import { describe, it } from 'node:test';
import assert from 'node:assert';
import BaseAdapter from '../../src/adapters/base-adapter.js';
import { createAdapter } from '../../src/adapters/registry/index.js';

const REQUIRED_FIELDS = ['target', 'port', 'service', 'success', 'vulnerabilities', 'rawOutput', 'error', 'adapter'];

describe('BaseAdapter — unified schema contract', () => {
  it('_makeResult generates all required fields', () => {
    const base   = new BaseAdapter('unit-test');
    const result = base._makeResult({
      target: '10.0.0.1', port: 80, service: 'http',
      success: true, vulnerabilities: [{ id: 'v1', name: 'unit finding' }],
      rawOutput: 'hello', error: null
    });
    for (const f of REQUIRED_FIELDS) {
      assert.ok(result.hasOwnProperty(f), `_makeResult must include field: ${f}`);
    }
    assert.strictEqual(result.adapter, 'unit-test');
    assert.strictEqual(result.success, true);
  });

  it('_makeResult defaults success=false, service=null, vulnerabilities=[], error=null', () => {
    const base   = new BaseAdapter('unit-test');
    const result = base._makeResult({ target: 'x', port: 0 });
    assert.strictEqual(result.success, false);
    assert.strictEqual(result.service, null);
    assert.deepStrictEqual(result.vulnerabilities, []);
    assert.strictEqual(result.error, null);
  });

  it('_parseParams throws if target is missing', () => {
    const base = new BaseAdapter('unit-test');
    assert.throws(() => base._parseParams({ port: 22 }));
  });

  it('_parseParams throws if port is missing', () => {
    const base = new BaseAdapter('unit-test');
    assert.throws(() => base._parseParams({ target: '1.2.3.4' }));
  });

  it('_parseParams coerces target→string and port→number', () => {
    const base = new BaseAdapter('unit-test');
    const p    = base._parseParams({ target: 1, port: '443' });
    assert.strictEqual(typeof p.target, 'string');
    assert.strictEqual(p.port, 443);
  });
});

describe('Registry — createAdapter validations', () => {
  it('createAdapter throws for unknown adapter name with helpful message', () => {
    assert.throws(() => { createAdapter('__nonexistent__'); }, /Unknown adapter/u);
  });

  it('createAdapter("nmap", {}) returns a NmapAdapter instance', () => {
    const inst = createAdapter('nmap', {});
    assert.ok(inst);
    assert.strictEqual(typeof inst.execute, 'function');
  });

  it('createAdapter("exploit", {}) returns an ExploitAdapter instance', () => {
    const inst = createAdapter('exploit', { db: {}, scanId: 1 });
    assert.ok(inst);
    assert.strictEqual(typeof inst.execute, 'function');
  });
});
