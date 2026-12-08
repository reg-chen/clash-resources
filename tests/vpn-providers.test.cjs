const fs = require('fs');
const vm = require('vm');
const assert = require('assert/strict');
const source = fs.readFileSync(__dirname + '/../overrides/vpn-providers.js', 'utf8');
const context = vm.createContext({});
vm.runInContext(source + '\nglobalThis.api = {main, VENDOR_DEFS, VPN_LOCATION_LABELS};', context);
const {main, VENDOR_DEFS, VPN_LOCATION_LABELS} = context.api;
const missing = VENDOR_DEFS.flatMap(v => v.locations.filter(l => !VPN_LOCATION_LABELS[l.path]).map(l => l.path));
assert.equal(missing.length, 0, 'every topology path needs a generated label');
const toggles = ['x-pia-openvpn','x-pia-wireguard','x-ss-openvpn','x-ss-wireguard'];
function flags(mask) { return Object.fromEntries(toggles.map((t,i)=>[t, !!(mask & (1<<i))])); }
function validate(config) {
  const groups = config['proxy-groups'];
  const names = groups.map(g=>g.name);
  const duplicates = names.filter((n,i)=>names.indexOf(n)!==i);
  assert.equal(duplicates.length, 0, 'duplicate group names: ' + duplicates.join(', '));
  for (const group of groups) {
    for (const name of group.use || []) assert.ok(config['proxy-providers'][name], 'missing provider '+name);
    for (const name of group.proxies || []) assert.ok(['DIRECT','REJECT'].includes(name) || names.includes(name), 'missing group '+name);
  }
}
for(let mask=0;mask<16;mask++) {
  const config = {'x-vpn-provider-override':true,...flags(mask),'proxy-groups':[{name:'PROXY',type:'select',proxies:['DIRECT']},{name:'AREA-COMBINE',type:'select',proxies:['DIRECT']}]};
  for(const key of ['x-pia-test','x-pia-test-slow','x-ss-test','x-ss-test-slow']) config[key]={'health-check':{enable:true,url:'https://example.com',interval:300}};
  const result = main(config);
  validate(result);
  if (mask === 15) {
    // Public override must not load or emit trademark logos by default.
    for (const vendor of VENDOR_DEFS) {
      const group = result['proxy-groups'].find(g => g.name ===
        (vendor.key === 'PIA' ? 'PIA-ALL' : 'SS-ALL'));
      assert.ok(group, vendor.key + ' ALL group not generated');
      assert.equal(Object.hasOwn(group, 'icon'), false, vendor.key + ' must be opt-in');
      assert.equal(vendor.icon, undefined, vendor.key + ' logo must remain commented');
    }
  }
  const once = JSON.stringify(result);
  result['x-vpn-provider-override']=true;
  Object.assign(result,flags(mask));
  validate(main(result));
  assert.equal(JSON.stringify(result),once,'rerun must be stable');
  if(mask===15) console.log('All enabled:', result['proxy-groups'].length, 'unique groups;',Object.keys(result['proxy-providers']).length,'providers');
}
console.log('PASS: all 16 toggle combinations, references and repeat application');

// Users can opt into the suggested logos by uncommenting exactly two JS lines.
const optInSource = source.replaceAll('    // icon: ', '    icon: ');
const optInContext = vm.createContext({});
vm.runInContext(optInSource + '\nglobalThis.api = {main, VENDOR_DEFS};', optInContext);
const optInConfig = {
  'x-vpn-provider-override': true,
  ...flags(15),
  'proxy-groups': [{name:'PROXY',type:'select',proxies:['DIRECT']}]
};
const optInResult = optInContext.api.main(optInConfig);
for (const vendor of optInContext.api.VENDOR_DEFS) {
  const group = optInResult['proxy-groups'].find(g =>
    g.name === (vendor.key === 'PIA' ? 'PIA-ALL' : 'SS-ALL'));
  assert.ok(group, vendor.key + ' opt-in group not generated');
  assert.equal(group.icon, vendor.icon);
  assert.match(group.icon, /^https:\/\/raw\.githubusercontent\.com\//);
}
console.log('PASS: commented trademark logos default-off; uncommenting works');


// Route groups must expose all locations from both enabled vendors.
for (const mask of [0, 3, 12, 15]) {
  const config = {
    'x-vpn-provider-override': true, ...flags(mask),
    'proxy-groups': ['HLS-PROXY', 'DRM-PROXY', 'BANKGOV-PROXY'].map(name => ({
      name, type:'select', proxies:['DIRECT']
    }))
  };
  const result = main(config);
  for (const name of ['HLS-PROXY', 'DRM-PROXY', 'BANKGOV-PROXY']) {
    const group = result['proxy-groups'].find(g => g.name === name);
    const proxies = Array.from(group.proxies);
    assert.equal(proxies.includes('SS-ALL'), !!(mask & 12), name + ' SS-ALL mask ' + mask);
    assert.equal(proxies.includes('PIA-ALL'), !!(mask & 3), name + ' PIA-ALL mask ' + mask);
    assert.equal(proxies.includes('PIA-ASIA'), false, name + ' must not inject PIA-ASIA');
  }
}
console.log('PASS: HLS/DRM/BANKGOV use enabled vendors ALL groups');



assert.equal(VPN_LOCATION_LABELS['IN\\delhi'], '印度-德里');
assert.equal(VPN_LOCATION_LABELS['IN\\mumbai'], '印度-孟買');
assert.equal(VPN_LOCATION_LABELS['DE\\berlin'], '德國-柏林');
assert.equal(VPN_LOCATION_LABELS['DE\\frankfurt'], '德國-法蘭克福');
// WireGuard topology may be empty in source until provisioning. Exercise shared
// OV/WG paths plus a distinct city without changing generated production data.
const provisioned = vm.createContext({});
vm.runInContext(source.replace('const PIA_WG_PATHS = [];',
  'const PIA_WG_PATHS = ["DE\\\\berlin", "JP\\\\tokyo"];') +
  '\nglobalThis.api = {VENDOR_DEFS, renderVendor};', provisioned);
const vendor = provisioned.api.VENDOR_DEFS[0];
const rendered = provisioned.api.renderVendor(vendor, flags(3), {hot:{},cold:{}});
const berlin = rendered.endpointGroups.filter(g => g.name === '🇩🇪 PIA-DE(德國-柏林)');
assert.equal(berlin.length, 1);
assert.equal(berlin[0].use.length, 2);
assert.ok(rendered.endpointGroups.some(g => g.name === '🇯🇵 PIA-JP(日本-東京)'));
console.log('PASS: shared OV/WG path has one canonical group and both providers');

// Runtime policy must cover both OpenVPN vendors and leave WireGuard alone.
const policyContext = vm.createContext({});
vm.runInContext(source +
  '\nglobalThis.policy = {VENDOR_DEFS, renderVendor, openVpnOverride, HOT_COUNTRIES};', policyContext);
const api = policyContext.policy;
const policyCases = [];
for (const definition of api.VENDOR_DEFS) {
  const result = api.renderVendor(definition, flags(15), {hot:{interval:300},cold:{interval:1800}});
  for (const group of result.endpointGroups) {
    const location = definition.locations.find(l => l.name === group.name);
    assert.ok(location, group.name);
    assert.equal(group.type, location.hot ? 'fallback' : 'select', group.name);
  }
  for (const [name, provider] of Object.entries(result.providers)) {
    if (name.startsWith('ov-')) {
      assert.ok(Array.isArray(provider.override['override-expr']), name);
    } else {
      assert.equal(provider.override, undefined, name);
    }
  }
  for (const cc of ['TW', 'DE']) {
    const location = definition.locations.find(l => l.country === cc);
    const providerName = 'ov-' + definition.key.toLowerCase() + '-' + location.id;
    const expressions = result.providers[providerName].override['override-expr'];
    assert.equal(expressions.length, cc === 'TW' ? 3 : 1);
    assert.equal(expressions[0], 'del(.ping, .["ping-restart"])');
    for (const proto of ['udp', 'tcp']) {
      for (const legacy of [false, true]) {
        const mapping = {name:providerName + '-' + proto,type:'openvpn',proto};
        if (legacy) Object.assign(mapping, {ping:999,'ping-restart':999});
        policyCases.push({
          name:definition.key + '-' + cc + '-' + proto + '-' + (legacy ? 'legacy' : 'new'),
          expressions, mapping, hot:cc === 'TW' && proto === 'udp',
        });
      }
    }
  }
}
// Reclassification uses the same HOT_COUNTRIES as group/health-check policy.
api.HOT_COUNTRIES.delete('TW');
vm.runInContext('globalThis.changedLocation = makeLocation("TW", "SS");', policyContext);
assert.equal(api.openVpnOverride(policyContext.changedLocation)['override-expr'].length, 1);
if (process.env.VPN_POLICY_CASES) {
  fs.writeFileSync(process.env.VPN_POLICY_CASES, JSON.stringify(policyCases, null, 2));
}
console.log('PASS: both OpenVPN vendors share keepalive policy; WireGuard is unaffected');

// Different endpoint cardinalities must remain vendor-local: PIA India is one
// country endpoint while SS India has two city endpoints. Even identical city
// paths across vendors must produce distinct provider/group identities.
function sourceWithTopology(original, topology) {
  for (const [name, paths] of Object.entries(topology)) {
    const declaration = new RegExp('const ' + name + ' = \\[[\\s\\S]*?\\];');
    assert.ok(declaration.test(original), 'missing generated array: ' + name);
    original = original.replace(declaration, () => 'const ' + name + ' = ' + JSON.stringify(paths) + ';');
  }
  return original;
}

const asymmetricContext = vm.createContext({});
vm.runInContext(sourceWithTopology(source, {
  PIA_OV_PATHS: ['TW', 'IN', 'CN', 'FR', 'DE\\berlin', 'US\\denver'],
  PIA_WG_PATHS: ['DE\\berlin', 'JP\\tokyo'],
  SURFSHARK_OV_PATHS: ['TW', 'IN\\delhi', 'IN\\mumbai', 'TH', 'FR\\paris', 'FR\\marseille', 'DE\\berlin'],
}) + '\nglobalThis.api = {main, VENDOR_DEFS};', asymmetricContext);
const asymmetricMain = asymmetricContext.api.main;
const asymBase = ['PROXY', 'AREA-COMBINE', 'AUTO-FAST', 'AUTO-SAFE', 'LB-HLS',
  'LB-STICKY', 'LB-ROBIN', 'LB-CONSISTENT', 'HLS-PROXY', 'DRM-PROXY', 'BANKGOV-PROXY'];
function asymmetricConfig(mask) {
  return {'x-vpn-provider-override':true, ...flags(mask),
    'proxy-groups': asymBase.map(name => ({name, type:'select', proxies:['REJECT']}))};
}
const plain = value => JSON.parse(JSON.stringify(value));
for (let mask = 0; mask < 16; mask++) {
  const result = asymmetricMain(asymmetricConfig(mask));
  validate(result);
  const groups = result['proxy-groups'];
  const byName = name => groups.find(g => g.name === name);
  const byPrefix = prefix => Object.keys(result['proxy-providers']).filter(name => name.startsWith(prefix));
  const expected = {
    'ov-pia-': ['tw','in','cn','fr','de-berlin','us-denver'],
    'wg-pia-': ['de-berlin','jp-tokyo'],
    'ov-ss-': ['tw','in-delhi','in-mumbai','th','fr-paris','fr-marseille','de-berlin'],
  };
  for (const [prefix, ids] of Object.entries(expected)) {
    const bit = {'ov-pia-':1,'wg-pia-':2,'ov-ss-':4}[prefix];
    assert.deepEqual(byPrefix(prefix).sort(), (mask & bit ? ids.map(id=>prefix+id) : []).sort());
  }
  const allPia = byName('PIA-ALL');
  const allSS = byName('SS-ALL');
  for (const [group, vendor] of [[allPia,'PIA'],[allSS,'SS']]) {
    if (group) for (const name of group.proxies || []) {
      assert.ok(name.includes(' '+vendor+'-'), 'cross-vendor endpoint: '+name);
    }
  }
  const india = groups.find(g => g.name.includes(' AREA-IN('));
  assert.equal(!!india, !!((mask & 1) && (mask & 4)));
  if (india) {
    assert.deepEqual(plain(india.proxies), [
      '🇮🇳 SS-IN(印度-德里)', '🇮🇳 SS-IN(印度-孟買)', '🇮🇳 PIA-IN(印度)',
    ]);
    assert.equal(india.proxies.length, 3);
    assert.ok(!groups.some(g=>g.name.includes(' AREA-CN(') || g.name.includes(' AREA-TH(')));
  }
  if ((mask & 1) && (mask & 2)) {
    const berlin = groups.filter(g=>g.name === '🇩🇪 PIA-DE(德國-柏林)');
    assert.equal(berlin.length, 1);
    assert.deepEqual(plain(berlin[0].use), ['wg-pia-de-berlin','ov-pia-de-berlin']);
  }
  if ((mask & 1) && (mask & 4)) {
    const berlin = groups.filter(g=>g.name.includes('-DE(德國-柏林)'));
    assert.equal(berlin.length, 2, 'shared city across vendors stays separate');
  }
  if (mask & 8) {
    assert.deepEqual(plain(allSS.use), ['hls-wg-ss','china-wg-ss','asia-extra-wg-ss','global-extra-wg-ss']);
    assert.deepEqual(plain(byName('SS-ASIA').use), ['hls-wg-ss','china-wg-ss','asia-extra-wg-ss']);
    assert.deepEqual(plain(byName('SS-EUROPE').use), ['global-extra-wg-ss']);
    assert.ok(byName('SS-EUROPE').filter);
  }
  const once = JSON.stringify(result);
  Object.assign(result, {'x-vpn-provider-override':true}, flags(mask));
  assert.equal(JSON.stringify(asymmetricMain(result)), once);
}
console.log('PASS: asymmetric vendor topology, exact city identity, area membership and aggregate WG isolation');
