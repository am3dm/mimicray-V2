/** @type {import('node:test')} */
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { VersionMapper, VersionManager } from '../../src/intelligence/version-mapper.js';

const vm = new VersionMapper();

describe('VersionMapper — real banner extraction', () => {
  it('extracts OpenSSH version from SSH banner', () => {
    const banner = 'SSH-2.0-OpenSSH_8.4p1 Ubuntu-6ubuntu2.4';
    const result = vm.extractVersion(banner, 'ssh');
    assert.ok(result, 'should detect service');
    assert.strictEqual(result.version.includes('8.4'), true, 'should match 8.4');
  });

  it('extracts Apache version from HTTP response header', () => {
    const banner = 'Server: Apache/2.4.49 (Ubuntu)';
    const result = vm.extractVersion(banner, 'apache');
    assert.ok(result, 'should detect service');
    assert.strictEqual(result.version?.startsWith('2.4'), true, 'should match 2.4.x');
  });

  it('extracts Nginx version from response header', () => {
    const banner = 'Server: nginx/1.18.0';
    const result = vm.extractVersion(banner, 'nginx');
    assert.ok(result, 'should detect service');
    assert.strictEqual(result.version, '1.18.0', 'should match exactly');
  });

  it('extracts MySQL version from banner', () => {
    const banner = 'MySQL 8.0.33-0ubuntu0.20.04.2';
    const result = vm.extractVersion(banner, 'mysql');
    assert.ok(result, 'should detect service');
    assert.strictEqual(result.version, '8.0.33');
  });

  it('returns null for empty/invalid banner', () => {
    assert.strictEqual(vm.extractVersion(''), null);
    assert.strictEqual(vm.extractVersion(null), null);
    assert.strictEqual(vm.extractVersion('no-version-here'), null);
  });

  it('maps service name to MSF module', () => {
    const mod = vm.mapServiceToMsfModule('smb');
    assert.ok(mod);
    assert.ok(mod.module.startsWith('exploit/windows/smb/'), 'SMB should map to MSF SMB module');
  });

  it('returns null for unknown service mapping', () => {
    assert.strictEqual(vm.mapServiceToMsfModule('totally_unknown_proto_xyz'), null);
  });

  it('finds version-specific MSF module for Apache 2.4.49', () => {
    const mod = vm.findVersionSpecificModule('apache', '2.4.49');
    assert.ok(mod);
    assert.ok(mod.module.includes('apache_mod_cgi'), 'Apache 2.4.49 should map to CVE-2021-41773 module');
  });

  it('returns default module for unrecorded version', () => {
    const mod = vm.findVersionSpecificModule('nginx', '9.9.9');
    assert.ok(mod);
    assert.strictEqual(mod.matchedVersion, 'default', 'unknown version should hit default fallback');
  });
});

describe('VersionManager — static helpers', () => {
  it('parseVersion returns { major, minor, patch, raw }', () => {
    const vmgr = new VersionManager();
    const p = vmgr.parseVersion('1.2.3');
    assert.deepStrictEqual(p, { major: 1, minor: 2, patch: 3, raw: '1.2.3' });
  });

  it('parseVersion handles missing segments', () => {
    const vmgr = new VersionManager();
    const p = vmgr.parseVersion('2');
    assert.strictEqual(p.major, 2);
    assert.strictEqual(p.minor, 0);
    assert.strictEqual(p.patch, 0);
  });

  it('compareVersions > < ==', () => {
    const vmgr = new VersionManager();
    assert.strictEqual(vmgr.compareVersions('2.1', '>', '2.0'), true);
    assert.strictEqual(vmgr.compareVersions('1.9', '<', '2.0'), true);
    assert.strictEqual(vmgr.compareVersions('3.0', '==', '3.0'), true);
  });

  it('isVersionInRange handles dash range', () => {
    const vmgr = new VersionManager();
    assert.strictEqual(vmgr.isVersionInRange('2.4.49', '2.4.0-2.4.50'), true);
    assert.strictEqual(vmgr.isVersionInRange('9.9.9', '2.4.0-2.4.50'), false);
  });

  it('isVersionInRange handles wildcard', () => {
    const vmgr = new VersionManager();
    assert.strictEqual(vmgr.isVersionInRange('1.20.0', '1.20.*'), true);
    assert.strictEqual(vmgr.isVersionInRange('1.21.0', '1.20.*'), false);
  });
});
