const assert = require('node:assert/strict');
const { test } = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.join(__dirname, '..', 'extension');
function event() {
    const callbacks = [];
    return { addListener: cb => callbacks.push(cb), fire: (...args) => callbacks.forEach(cb => cb(...args)) };
}
const settle = () => new Promise(resolve => setImmediate(resolve));
function harness() {
    const rules = new Map([[9200, {id:9200}], [20007, {id:20007}], [555, {id:555}]]);
    const alarms = new Map([['navigation_permission_expiry', {name:'navigation_permission_expiry'}]]);
    const tabs = new Map();
    const controls = { result: {decision:'ALLOW', known_threat:false, ml_score:0.1, ml_threshold:0.49} };
    const getURL = s => 'chrome-extension://test/' + s;
    const chrome = {
        runtime: {getURL},
        declarativeNetRequest: {
            getSessionRules: async () => [...rules.values()],
            updateSessionRules: async ({removeRuleIds=[], addRules=[]}) => {
                if (addRules.length && controls.failInstall) throw Error('Install failed');
                removeRuleIds.forEach(id => rules.delete(id));
                addRules.forEach(rule => { assert(!rules.has(rule.id)); rules.set(rule.id, rule); });
            },
            isRegexSupported: async () => ({isSupported: !controls.badRegex})
        },
        alarms: {
            create: async (name, options) => alarms.set(name, {name, scheduledTime:options.when}),
            clear: async name => alarms.delete(name),
            getAll: async () => [...alarms.values()],
            onAlarm: event()
        },
        tabs: {
            get: async id => { if (!tabs.has(id)) throw Error('Tab closed'); return tabs.get(id); },
            update: async (id, {url}) => {
                if (controls.failUpdate) throw Error('Update failed');
                tabs.set(id, {url});
            },
            onUpdated:event(), onRemoved:event()
        }
    };
    const sandbox = vm.createContext({ chrome, URL, console, analyzeURL: async url => controls.analyze ? controls.analyze(url) : controls.result });
    for (const name of ['url_validator.js','navigation_authorization.js']) {
        vm.runInContext(fs.readFileSync(path.join(root,name),'utf8'), sandbox);
    }
    const api = vm.runInContext('NavigationAuthorization',sandbox);
    function gate(id, url='https://example.com/') {
        const sender = {tab:{id}, frameId:0, url:getURL('navigation_gate.html')+'#'+url};
        tabs.set(id,{url:sender.url});
        return sender;
    }
    return {rules, alarms, tabs, chrome, controls, api, gate};
}
test('startup revokes old permissions but preserves unrelated rules',async()=>{
    const h=harness(); await h.api.initialize();
    assert.deepEqual([...h.rules.keys()],[555]); assert.equal(h.alarms.size,0);
});
test('concurrent tabs receive separate exact GET rules, cleanup is isolated',async()=>{
    const h=harness(), a='https://example.com/a?x=1#section', b='https://github.com/';
    const [r1,r2]=await Promise.all([h.api.authorize(a,h.gate(1,a)),h.api.authorize(b,h.gate(2,b))]);
    assert.notEqual(r1.ruleId,r2.ruleId);
    const rule=h.rules.get(r1.ruleId);
    assert.equal(rule.priority,100); assert.equal(rule.condition.tabIds[0],1);
    assert.equal(rule.condition.requestMethods[0],'get');
    assert.equal(rule.condition.resourceTypes[0],'main_frame');
    const re=new RegExp(rule.condition.regexFilter);
    assert(re.test('https://example.com/a?x=1')); assert(!re.test('https://example.com/a?x=2'));
    h.tabs.set(1,{url:a,status:'complete'});
    h.chrome.tabs.onUpdated.fire(1,{status:'complete'},{url:a}); await settle();
    assert(!h.rules.has(r1.ruleId)); assert(h.rules.has(r2.ruleId));
    h.chrome.tabs.onRemoved.fire(2); await settle();
    assert(!h.rules.has(r2.ruleId)); assert.equal(h.alarms.size,0);
});
test('duplicate requests in same tab are rejected',async()=>{
    const h=harness(), url='https://example.com/', sender=h.gate(1,url);
    let release; h.controls.analyze=()=>new Promise(r=>release=r);
    const p=h.api.authorize(url,sender); await settle();
    await assert.rejects(h.api.authorize(url,sender),/in progress/);
    release(h.controls.result); await p;
});
test('stale alarm cannot revoke a newer permission using the same rule ID',async()=>{
    const h=harness(), url='https://example.com/';
    const a=await h.api.authorize(url,h.gate(1,url)); const old=[...h.alarms.values()][0];
    h.chrome.tabs.onRemoved.fire(1); await settle();
    const b=await h.api.authorize(url,h.gate(2,url)); assert.equal(a.ruleId,b.ruleId);
    h.chrome.alarms.onAlarm.fire(old); await settle(); assert(h.rules.has(b.ruleId));
    h.chrome.alarms.onAlarm.fire([...h.alarms.values()][0]); await settle(); assert(!h.rules.has(b.ruleId));
});
test('warning, known threat, and above-threshold score do not grant permission',async()=>{
    const h=harness(), url='https://example.com/';
    for (const result of [{decision:'WARN'}, {...h.controls.result,known_threat:true}, {...h.controls.result,ml_score:0.9}]) {
        h.controls.result=result; await assert.rejects(h.api.authorize(url,h.gate(1,url)),/not approved/);
    }
    assert.deepEqual([...h.rules.keys()],[555]);
});
test('changed tab context is rejected after backend check',async()=>{
    const h=harness(), url='https://example.com/';
    h.controls.analyze=async()=>{h.tabs.set(1,{url:'https://other.com/'}); return h.controls.result;};
    await assert.rejects(h.api.authorize(url,h.gate(1,url)),/context has changed/);
    assert.deepEqual([...h.rules.keys()],[555]);
});
test('failed rule install and failed tab update leave no permission',async()=>{
    const h=harness(), url='https://example.com/';
    h.controls.failInstall=true; await assert.rejects(h.api.authorize(url,h.gate(1,url)),/Install failed/);
    h.controls.failInstall=false; h.controls.failUpdate=true; await assert.rejects(h.api.authorize(url,h.gate(1,url)),/Update failed/);
    assert.deepEqual([...h.rules.keys()],[555]); assert.equal(h.alarms.size,0);
});
test('synthetic destinations and wrong sender are rejected',async()=>{
    const h=harness(), url='https://example.com/';
    const synthetic='https://abc.example.test/';
    await assert.rejects(h.api.authorize(synthetic,h.gate(1,synthetic)),/not eligible/);
    await assert.rejects(h.api.authorize(url,{...h.gate(1,url),frameId:1}),/Invalid browser context/);
    await assert.rejects(h.api.authorize(url,{...h.gate(1,url),url:'https://other.com/'}),/Unauthorized/);
});

test('missing tab URL fails closed with a diagnostic', async()=>{
    const h=harness(), url='https://example.com/', sender=h.gate(1,url);
    h.tabs.set(1,{});
    await assert.rejects(h.api.authorize(url,sender), /AUTH_TAB_URL_UNAVAILABLE/);
    assert.deepEqual([...h.rules.keys()],[555]);
});


test('redirect to a different gated URL revokes the old grant and independently verifies the new URL', async()=>{
    const h=harness(), a='https://example.com/', b='https://example.com/next';
    const checked=[];
    h.controls.analyze=async url=>{checked.push(url); return h.controls.result;};
    const first=await h.api.authorize(a,h.gate(1,a));
    const oldAlarm=[...h.alarms.values()][0];
    const next=await h.api.authorize(b,h.gate(1,b));
    assert.deepEqual(checked,[a,b]);
    assert.equal(h.rules.size,2);
    const re=new RegExp(h.rules.get(next.ruleId).condition.regexFilter);
    assert(re.test(b)); assert(!re.test(a));
    assert.equal(h.alarms.size,1);
    h.chrome.alarms.onAlarm.fire(oldAlarm); await settle();
    assert(h.rules.has(next.ruleId));
});
test('redirect to a warned destination revokes previous permission and grants nothing', async()=>{
    const h=harness(), a='https://example.com/', b='https://example.com/next';
    await h.api.authorize(a,h.gate(1,a));
    h.controls.result={decision:'WARN'};
    await assert.rejects(h.api.authorize(b,h.gate(1,b)), /not approved/);
    assert.deepEqual([...h.rules.keys()],[555]); assert.equal(h.alarms.size,0);
});
test('reentry to the same network URL fails closed instead of repeating authorization', async()=>{
    const h=harness(), a='https://example.com/';
    await h.api.authorize(a,h.gate(1,a));
    await assert.rejects(h.api.authorize(a,h.gate(1,a)), /AUTH_NAVIGATION_LOOP/);
    assert.deepEqual([...h.rules.keys()],[555]); assert.equal(h.alarms.size,0);
});
test('delayed completion event does not delete a newer grant while its navigation is loading',async()=>{
    const h=harness(), a='https://example.com/', b='https://example.com/next';
    await h.api.authorize(a,h.gate(1,a));
    const next=await h.api.authorize(b,h.gate(1,b));
    h.tabs.set(1,{url:b,status:'loading'});
    h.chrome.tabs.onUpdated.fire(1,{status:'complete'},{url:a}); await settle();
    assert(h.rules.has(next.ruleId));
    h.tabs.set(1,{url:b,status:'complete'});
    h.chrome.tabs.onUpdated.fire(1,{status:'complete'},{url:b}); await settle();
    assert(!h.rules.has(next.ruleId));
});
