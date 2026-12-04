const assert = require('node:assert/strict');
const {test} = require('node:test');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname,'..','extension','navigation_rules.js'),'utf8');
function harness() {
    const rules = new Map([ [9102,{id:9102}], [9111,{id:9111}], [10000,{id:10000,priority:1000}] ]);
    const controls = {supported:true, updates:0};
    const chrome = {runtime:{getURL: p=>'chrome-extension://test/'+p}, declarativeNetRequest:{
        getDynamicRules:async()=>[...rules.values()],
        isRegexSupported:async()=>({isSupported:controls.supported}),
        updateDynamicRules:async({removeRuleIds,addRules})=>{
            controls.updates++; removeRuleIds.forEach(id=>rules.delete(id)); addRules.forEach(r=>rules.set(r.id,r));
        }
    }};
    const context = vm.createContext({chrome});
    vm.runInContext(source,context);
    return {rules,controls,api:vm.runInContext('NavigationRules',context)};
}
function matches(rule, url, method='get', type='main_frame') {
    const c=rule.condition; const host=new URL(url).hostname;
    return c.requestMethods.includes(method) && c.resourceTypes.includes(type) &&
        !(c.excludedRequestDomains||[]).some(domain=>host===domain||host.endsWith('.'+domain)) &&
        new RegExp(c.regexFilter).test(url);
}
test('migration removes legacy scope rules and preserves threat rules',async()=>{
    const h=harness(); const s=await h.api.initialize();
    assert.equal(s.generalInterceptionEnabled,true); assert.equal(s.verified,true);
    assert.deepEqual([...h.rules.keys()].sort(),[9100,9103,10000].sort());
    assert(h.rules.get(9100).priority<h.rules.get(10000).priority);
    assert(h.rules.get(9100).priority<100);
});
test('general rule captures arbitrary destinations and preserves query',async()=>{
    const h=harness(); await h.api.initialize(); const r=h.rules.get(9100);
    for (const url of ['https://www.iana.org/domains?q=a%20b&x=2','http://example.net:8080/','https://192.0.2.1/','https://sample.example.test/login']) {
        assert(matches(r,url));
        const m=url.match(new RegExp(r.condition.regexFilter));
        assert.equal(m[1],url);
        assert.equal(r.action.redirect.regexSubstitution,'chrome-extension://test/navigation_gate.html#\\1');
    }
});
test('local backend, POST and non-main-frame requests are outside general rule',async()=>{
    const h=harness(); await h.api.initialize(); const r=h.rules.get(9100);
    for(const url of ['http://localhost:8000/docs','http://127.0.0.1:8000/health','http://app.localhost:8080/']) assert(!matches(r,url));
    assert(!matches(r,'https://example.net/','post')); assert(!matches(r,'https://example.net/','get','sub_frame'));
    assert(matches(h.rules.get(9103),'http://127.0.0.1:8080/safe_test.html'));
    assert(!matches(h.rules.get(9103),'http://127.0.0.1:8080/dnr_test.html'));
});
test('unsupported regex does not remove existing rules',async()=>{
    const h=harness(); h.controls.supported=false;
    await assert.rejects(h.api.initialize(),/Unsupported navigation regex/);
    assert.equal(h.controls.updates,0); assert(h.rules.has(9102));
    assert.equal((await h.api.getStatus()).generalInterceptionEnabled,false);
});
test('rule verification rejects unexpected narrowing and repairs it',async()=>{
    const h=harness(); await h.api.initialize(); h.rules.get(9100).condition.requestDomains=['example.com'];
    assert.equal((await h.api.getStatus()).verified,false);
    await h.api.initialize(); assert.equal((await h.api.getStatus()).verified,true);
});
test('verified rule installation is idempotent and concurrent calls share one operation',async()=>{
    const h=harness(); await Promise.all([h.api.initialize(),h.api.initialize()]); await h.api.initialize();
    assert.equal(h.controls.updates,1);
});
