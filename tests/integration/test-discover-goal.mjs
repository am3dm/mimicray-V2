/**
 * test-discover-goal.mjs — integration: verify goal→step→adapter mapping for `discover`.
 *
 * Runs entirely against in-memory state (GoalEngine + Registry);
 * no external tool or Docker process is hit here.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { GoalEngine } from '../../src/orchestrator/goal.js';
import { getAdapterByStep, STEP_ADAPTER_MAP, ADAPTER_REGISTRY } from '../../src/adapters/registry/index.js';

const ge = new GoalEngine();

describe('Integration — discover goal decomposition', () => {
  it('all steps resolve to a real adapter in ADAPTER_REGISTRY', () => {
    const d = ge.decomposeGoal('discover');
    for (const step of d.steps) {
      const adapterName = STEP_ADAPTER_MAP[step.name];
      assert.ok(adapterName, `STEP_ADAPTER_MAP missing entry for: ${step.name}`);
      assert.ok(ADAPTER_REGISTRY[adapterName], `ADAPTER_REGISTRY missing factory: ${adapterName}`);

      // The factory must return an object with .toolName
      const inst = ADAPTER_REGISTRY[adapterName]({});
      assert.ok(inst, `${adapterName} factory returned falsy`);
      assert.strictEqual(typeof inst.execute, 'function', `${adapterName} must expose execute()`);
    }
  });

  it('goal decomposition produces non-empty steps array', () => {
    const d = ge.decomposeGoal('discover');
    assert.ok(d.steps.length >= 1, 'discover needs at least 1 step');
    assert.strictEqual(d.goal, 'discover');
  });

  it('goal overall name/description are non-trivial strings', () => {
    const d = ge.decomposeGoal('discover');
    assert.match(d.goalName, /\w/);
    assert.match(d.description, /\w/);
  });

  it('totalSteps equals steps.length', () => {
    const d = ge.decomposeGoal('discover');
    assert.strictEqual(d.totalSteps, d.steps.length);
  });

  it('getNextStep for final step returns null', () => {
    assert.strictEqual(ge.getNextStep('nmap_scan', { goal: 'discover' }), null);
  });
});

describe('Integration — discover goal | v3.0 pipeline smoke check via DagController', () => {
  const steps = ['nmap_discovery', 'nmap_scan'];

  for (const s of steps) {
    it(`registry resolves "${s}" via getAdapterByStep`, () => {
      const inst = getAdapterByStep(s, {});
      assert.ok(inst, `getAdapterByStep("${s}") returned null`);
      assert.strictEqual(typeof inst.execute, 'function');
    });
  }
});
