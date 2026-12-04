const assert = require('node:assert/strict');
const {test} = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '..', 'extension', 'threat_rules.js'), 'utf8');
const target = 'http://127.0.0.1:8080/dynamic_test.html';

function harness() {
    const rules = new Map([[9100, {id: 9100, priority: 10}], [10003, {id: 10003, priority: 1000}]]);
    const chrome = {declarativeNetRequest: {
        isRegexSupported: async ({regex}) => ({isSupported: !!new RegExp(regex)}),
        getDynamicRules: async () => [...rules.values()],
        updateDynamicRules: async ({removeRuleIds, addRules}) => {
            removeRuleIds.forEach(id => rules.delete(id));
            addRules.forEach(rule => rules.set(rule.id, rule));
        }
    }};
    const ctx = vm.createContext({chrome, URL});
    vm.runInContext(source, ctx);
    return {api: vm.runInContext('ThreatRules', ctx), rules};
}

test('exact dynamic threat rule preserves the destination boundary and priority', async () => {
    const {api, rules} = harness();
    const result = await api.synchronize([target]);
    assert.equal(result.installedRules, 1);
    const rule = rules.get(10000);
    assert.equal(rule.action.type, 'redirect');
    assert.equal(rule.action.redirect.extensionPath, '/threat_blocked.html');
    assert(rule.priority > 100); // Current temporary allow priority.
    assert(rule.priority > rules.get(9100).priority);
    assert.equal(rule.condition.resourceTypes.join(','), 'main_frame');
    const regex = new RegExp(rule.condition.regexFilter);
    assert(regex.test(target));
    for (const url of [target + '?different=1', target + '/extra',
        target.replace('127.0.0.1', '127.0.0.2'), target.replace('8080', '8081')]) {
        assert(!regex.test(url), url);
    }
});

test('feed synchronization replaces only managed threat rules', async () => {
    const {api, rules} = harness();
    await api.synchronize([target, target, target + '#fragment']);
    assert.equal(rules.size, 2);
    assert(rules.has(9100));
    assert(!rules.has(10003));
    await api.synchronize([]);
    assert.deepEqual([...rules.keys()], [9100]);
});

test('unsupported URL schemes and embedded credentials do not create rules', async () => {
    const {api} = harness();
    const result = await api.createRules(['javascript:alert(1)', 'https://user:pass@example.test/', target]);
    assert.equal(result.length, 1);
    assert(new RegExp(result[0].condition.regexFilter).test(target));
});
