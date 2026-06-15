/**
 * test-web-deep-goal.mjs — integration: verify web_deep goal has 5 adapter steps,
 * each of which resolves via the registry and can be instantiated.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { GoalEngine } from '../../src/orchestrator/goal.js';
import { getAdapterByStep, STEP_ADAPTER_MAP } from '../../src/adapters/registry/index.js';

const ge = new GoalEngine();
const EXPECTED_WEB_DEEP_STEPS = ['nmap_scan', 'zap_scan', 'ffuf_scan', 'sqlmap_scan', 'commix_scan'];

describe('Integration — web_deep goal (5 adapter steps)', () => {
  it('decomposeGoal produces exactly 5 steps in the expected order', () => {
    const d = ge.decomposeGoal('web_deep');
    assert.strictEqual(d.steps.length, EXPECTED_WEB_DEEP_STEPS.length);
    const names = d.steps.map(s => s.name);
    assert.deepStrictEqual(names, EXPECTED_WEB_DEEP_STEPS,
      `web_deep steps should be: ${EXPECTED_WEB_DEEP_STEPS.join(' → ')}`);
  });

  it('every step name appears in STEP_ADAPTER_MAP', () => {
    for (const step of EXPECTED_WEB_DEEP_STEPS) {
      assert.ok(STEP_ADAPTER_MAP[step], `STEP_ADAPTER_MAP missing: ${step}`);
    }
  });

  it('every step resolves to a real adapter instance with execute() method', () => {
    for (const step of EXPECTED_WEB_DEEP_STEPS) {
      const inst = getAdapterByStep(step, { scanId: 1 });
      assert.ok(inst, `No adapter instance for step: ${step}`);
      assert.strictEqual(typeof inst.execute, 'function');
      assert.strictEqual(typeof inst._makeResult, 'function');
      assert.strictEqual(typeof inst._parseParams, 'function');
    }
  });
});
