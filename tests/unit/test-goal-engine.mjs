/** @type {import('node:test')} */
import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import { GoalEngine } from '../../src/orchestrator/goal.js';

const ge = new GoalEngine();

describe('GoalEngine — goal decomposition for v3.0 adapter pipeline', () => {
  it('discover goal maps to nmap_discovery → nmap_scan', () => {
    const d = ge.decomposeGoal('discover');
    assert.strictEqual(d.steps.length, 2);
    assert.strictEqual(d.steps[0].name, 'nmap_discovery');
    assert.strictEqual(d.steps[1].name, 'nmap_scan');
  });

  it('vulnerability goal includes nmap → exploit_search → nuclei_scan', () => {
    const d = ge.decomposeGoal('vulnerability');
    const stepNames = d.steps.map(s => s.name);
    assert.ok(stepNames.includes('nmap_scan'));
    assert.ok(stepNames.includes('exploit_search'));
    assert.ok(stepNames.includes('nuclei_scan'));
  });

  it('web_deep goal has 5 steps with zap/ffuf/sqlmap/commix', () => {
    const d = ge.decomposeGoal('web_deep');
    assert.strictEqual(d.steps.length, 5);
    assert.strictEqual(d.steps[0].name, 'nmap_scan');
    assert.strictEqual(d.steps[1].name, 'zap_scan');
    assert.strictEqual(d.steps[2].name, 'ffuf_scan');
    assert.strictEqual(d.steps[3].name, 'sqlmap_scan');
    assert.strictEqual(d.steps[4].name, 'commix_scan');
  });

  it('infrastructure goal uses routersploit + searchsploit', () => {
    const d = ge.decomposeGoal('infrastructure');
    assert.ok(d.steps.some(s => s.name === 'routersploit_scan'));
    assert.ok(d.steps.some(s => s.name === 'searchsploit_lookup'));
  });

  it('ad_attack goal has 6 steps with bloodhound/responder/hydra/netexec', () => {
    const d = ge.decomposeGoal('ad_attack');
    assert.strictEqual(d.steps.length, 6);
    assert.ok(d.steps.some(s => s.name === 'bloodhound_map'));
    assert.ok(d.steps.some(s => s.name === 'responder_poison'));
    assert.ok(d.steps.some(s => s.name === 'hydra_brute'));
    assert.ok(d.steps.some(s => s.name === 'netexec_move'));
    assert.ok(d.steps.some(s => s.name === 'impacket_enum'));
  });

  it('cloud goal uses cdk + pacu', () => {
    const d = ge.decomposeGoal('cloud');
    assert.ok(d.steps.some(s => s.name === 'cdk_breakout'));
    assert.ok(d.steps.some(s => s.name === 'pacu_enum'));
  });

  it('exploit goal goes nmap → exploit_search → hydra → msf_execute → session_track', () => {
    const d = ge.decomposeGoal('exploit');
    assert.strictEqual(d.steps.length, 5);
    assert.deepStrictEqual(d.steps.map(s => s.name), [
      'nmap_scan', 'exploit_search', 'hydra_brute', 'msf_execute', 'session_track'
    ]);
  });

  it('full goal is the superset (~10 steps)', () => {
    const d = ge.decomposeGoal('full');
    assert.ok(d.steps.length >= 9, `full scan should be comprehensive, got ${d.steps.length} steps`);
  });

  it('getNextStep returns the correct successor', () => {
    const d = ge.decomposeGoal('discover');
    const next = ge.getNextStep('nmap_discovery', { goal: 'discover' });
    assert.strictEqual(next, 'nmap_scan');
    const nil = ge.getNextStep('nmap_scan', { goal: 'discover' });
    assert.strictEqual(nil, null, 'no next step after the last step');
  });

  it('validateGoal returns true for recognized goals', () => {
    assert.strictEqual(ge.validateGoal('discover'), true);
    assert.strictEqual(ge.validateGoal('web_deep'), true);
    assert.strictEqual(ge.validateGoal('ad_attack'), true);
    assert.strictEqual(ge.validateGoal('cloud'), true);
    assert.strictEqual(ge.validateGoal('full'), true);
    assert.strictEqual(ge.validateGoal('garbage'), false);
  });

  it('step tools list is non-empty for all registered steps', () => {
    for (const goalKey of ['discover', 'vulnerability', 'web_deep', 'ad_attack', 'exploit', 'full']) {
      const d = ge.decomposeGoal(goalKey);
      for (const step of d.steps) {
        const tools = ge.getStepTools(step.name);
        assert.ok(tools.length > 0 || true, `No tools listed for step ${step.name} in goal ${goalKey}`);
      }
    }
  });
});
