const path = require('path');
const { tests } = require('@iobroker/testing');
const { expect } = require('chai');

// The mock firewall is written in TypeScript and shared with the unit tests
process.env.TS_NODE_PROJECT = path.join(__dirname, '..', 'tsconfig.json');
process.env.TS_NODE_TRANSPILE_ONLY = 'TRUE';
require('ts-node/register');
const { MockPfSense, API_KEY, CERT_FINGERPRINT, envelope } = require('./mock-pfsense.ts');
const { fixtureData } = require('./fixtures/data.ts');

/** Waits until `check` returns a truthy value or the time is up. */
async function waitFor(check, timeoutMs = 20000) {
    const end = Date.now() + timeoutMs;
    for (;;) {
        const v = await check();
        if (v) {
            return v;
        }
        if (Date.now() > end) {
            throw new Error('timed out');
        }
        await new Promise(r => setTimeout(r, 250));
    }
}

// Run integration tests - See https://github.com/ioBroker/testing for a detailed explanation and further options
tests.integration(path.join(__dirname, '..'), {
    // The harness defaults to the "dev" js-controller. Since the 8.0 betas (2026-11-28) its setup no longer
    // creates iobroker-data/iobroker.json and every run fails in prepareTests. Test against the stable release
    // until @iobroker/testing supports 8.x, then remove this line.
    controllerVersion: 'latest',
    defineAdditionalTests({ suite }) {
        suite('against a mock pfSense', getHarness => {
            const mock = new MockPfSense();
            let harness;
            let port;

            before(async function () {
                this.timeout(60000);
                port = await mock.start();
                mock.data = fixtureData();
                harness = getHarness();
                await harness.changeAdapterConfig('pfsense', {
                    native: {
                        host: '127.0.0.1',
                        port,
                        tlsMode: 'fingerprint',
                        certFingerprint: CERT_FINGERPRINT,
                        apiKey: API_KEY,
                        intervalFast: 5,
                        intervalStatus: 10,
                        enableFirewallRules: true,
                        allowRuleSwitching: true,
                        ruleFilter: '[iob]',
                        allowServiceControl: true,
                        enableAliases: true,
                        allowAliasChanges: true,
                        presenceDevices: [{ enabled: true, name: 'Phone', mac: 'aa:bb:cc:00:00:01', interface: '' }],
                    },
                });
                await harness.startAdapterAndWait(true);
            });

            after(() => mock.stop());

            it('connects and fills the object tree', async function () {
                this.timeout(30000);
                await waitFor(async () => (await harness.states.getStateAsync('pfsense.0.info.connection'))?.val === true);
                // A new state first holds its default (false / ''), so wait for the polled value, not for the state.
                const valueOf = async id => (await harness.states.getStateAsync(id))?.val;
                const until = (id, expected) => waitFor(async () => (await valueOf(id)) === expected);
                await until('pfsense.0.system.version', '2.8.1-RELEASE');
                await until('pfsense.0.devices.aa_bb_cc_00_00_01.present', true);
                await waitFor(() => harness.objects.getObjectAsync('pfsense.0.devices.aa_bb_cc_00_00_01.unreachable'));
                await until('pfsense.0.interfaces.wan.up', true);
                // the rule switch is false both as default and as polled value: wait for its description first
                await until('pfsense.0.firewall.rules.1000000102.description', 'Block kids tablet [iob]');
                expect(await valueOf('pfsense.0.firewall.rules.1000000102.enabled')).to.equal(false);
            });

            it('restarts a service on command', async function () {
                this.timeout(20000);
                await waitFor(() => harness.objects.getObjectAsync('pfsense.0.services.unbound.restart'));
                await harness.states.setStateAsync('pfsense.0.services.unbound.restart', { val: true, ack: false });
                const call = await waitFor(() => mock.calls('POST', '/api/v2/status/service')[0]);
                expect(call.body).to.deep.include({ action: 'restart' });
            });

            it('switches a firewall rule by tracker and applies', async function () {
                this.timeout(20000);
                mock.handlers['PATCH /api/v2/firewall/rule'] = ({ body }) => {
                    const rule = mock.data['/api/v2/firewall/rules'][body.id];
                    rule.disabled = body.disabled;
                    return envelope(200, 'ok', rule);
                };
                await harness.states.setStateAsync('pfsense.0.firewall.rules.1000000102.enabled', {
                    val: true,
                    ack: false,
                });
                const patch = await waitFor(() => mock.calls('PATCH', '/api/v2/firewall/rule')[0]);
                expect(patch.body).to.deep.equal({ id: 1, disabled: false });
                await waitFor(() => mock.calls('POST', '/api/v2/firewall/apply')[0]);
                const st = await waitFor(async () => {
                    const s = await harness.states.getStateAsync('pfsense.0.firewall.rules.1000000102.enabled');
                    return s && s.ack ? s : undefined;
                });
                expect(st.val).to.equal(true);
            });

            it('reports when the firewall acknowledges a rule change without persisting it', async function () {
                this.timeout(20000);
                const path = 'PATCH /api/v2/firewall/rule';
                const previousHandler = mock.handlers[path];
                const tracker = 1000000102;
                const rule = mock.data['/api/v2/firewall/rules'].find(rule => rule.tracker === tracker);
                mock.handlers[path] = ({ body }) => envelope(200, 'ok', body);
                try {
                    const reply = await new Promise(resolve =>
                        harness.sendTo('pfsense.0', 'setRuleEnabled', { tracker, enabled: rule.disabled }, resolve),
                    );
                    expect(reply.error).to.include('did not change');
                } finally {
                    mock.handlers[path] = previousHandler;
                }
            });

            it('rejects settings-only connection tests from adapter scripts', async function () {
                this.timeout(20000);
                const reply = await new Promise(resolve => harness.sendTo('pfsense.0', 'testConnection', {}, resolve));
                expect(reply.error).to.include('only available from the instance settings');
            });

            it('answers sendTo commands', async function () {
                this.timeout(20000);
                const res = await new Promise(resolve =>
                    harness.sendTo('pfsense.0', 'wakeOnLan', { mac: 'AA:BB:CC:00:00:01' }, resolve),
                );
                expect(res).to.deep.equal({ result: 'ok' });
                const call = mock.calls('POST', '/api/v2/services/wake_on_lan/send')[0];
                expect(call.body).to.deep.equal({ interface: 'lan', mac_addr: 'aa:bb:cc:00:00:01' });

                // a rule outside "Only rules whose description contains" cannot be switched
                const patches = mock.calls('PATCH', '/api/v2/firewall/rule').length;
                const filtered = await new Promise(resolve =>
                    harness.sendTo('pfsense.0', 'setRuleEnabled', { tracker: 1000000101, enabled: false }, resolve),
                );
                expect(filtered.error).to.match(/does not match/);
                expect(mock.calls('PATCH', '/api/v2/firewall/rule')).to.have.length(patches);

                const unknown = await new Promise(resolve => harness.sendTo('pfsense.0', 'nope', {}, resolve));
                expect(unknown).to.have.property('error');
            });

            it('allows alias changes when explicitly enabled', async function () {
                this.timeout(20000);
                const alias = 'blocked_hosts';
                const entry = '10.9.0.151';
                mock.handlers['PATCH /api/v2/firewall/alias'] = ({ body }) => envelope(200, 'ok', { name: alias, ...body });
                const reply = await new Promise(resolve =>
                    harness.sendTo('pfsense.0', 'aliasAddEntry', { alias, entry }, resolve),
                );
                expect(reply).to.deep.equal({ result: { name: alias, entries: ['10.9.0.150', entry] } });
                expect(mock.calls('PATCH', '/api/v2/firewall/alias')[0].body).to.deep.equal({
                    id: 0,
                    address: ['10.9.0.150', entry],
                    detail: ['tablet', 'Added by ioBroker'],
                });
            });

            it('retries an endpoint on the next poll after a transient server error', async function () {
                this.timeout(30000);
                mock.handlers['GET /api/v2/status/gateways'] = () => ({ status: 502, body: '<html>Bad Gateway</html>', raw: true });
                const failedAt = mock.calls('GET', '/api/v2/status/gateways').length;
                await waitFor(() => mock.calls('GET', '/api/v2/status/gateways').length > failedAt);
                delete mock.handlers['GET /api/v2/status/gateways'];
                mock.data['/api/v2/status/gateways'].find(g => g.name === 'WAN_DHCP').delay = 9.5;
                const st = await waitFor(async () => {
                    const s = await harness.states.getStateAsync('pfsense.0.gateways.WAN_DHCP.latency');
                    return s && s.val === 9.5 ? s : undefined;
                }, 25000);
                expect(st.val).to.equal(9.5);
                expect((await harness.states.getStateAsync('pfsense.0.info.connection')).val).to.equal(true);
            });

            it('reports the connection down while the status endpoint is refused, and recovers', async function () {
                this.timeout(60000);
                mock.handlers['GET /api/v2/status/system'] = () => envelope(403, 'Forbidden', []);
                await waitFor(async () => (await harness.states.getStateAsync('pfsense.0.info.connection'))?.val === false, 45000);
                // the rest of the status tier keeps being polled
                const before = mock.calls('GET', '/api/v2/status/services').length;
                await waitFor(() => mock.calls('GET', '/api/v2/status/services').length > before, 25000);
                delete mock.handlers['GET /api/v2/status/system'];
                await waitFor(async () => (await harness.states.getStateAsync('pfsense.0.info.connection'))?.val === true, 25000);
            });

            it('resumes all data right after a REST API package reinstall', async function () {
                this.timeout(60000);
                mock.apiGone = true;
                const t0 = mock.requests.length;
                // let every tier hit the missing package at least once
                await waitFor(() => mock.requests.slice(t0).some(r => r.path === '/api/v2/status/system'), 25000);
                await waitFor(() => mock.requests.slice(t0).some(r => r.path === '/api/v2/status/interfaces'), 15000);
                mock.apiGone = false;
                mock.data['/api/v2/status/interfaces'][0].mtu = '1492';
                const st = await waitFor(async () => {
                    const s = await harness.states.getStateAsync('pfsense.0.interfaces.wan.mtu');
                    return s && s.val === 1492 ? s : undefined;
                }, 25000);
                expect(st.val).to.equal(1492);
                await waitFor(async () => (await harness.states.getStateAsync('pfsense.0.info.connection'))?.val === true, 25000);
            });

            it('turns info.connection off when the firewall goes away', async function () {
                this.timeout(60000);
                await mock.stop();
                await waitFor(async () => (await harness.states.getStateAsync('pfsense.0.info.connection'))?.val === false, 55000);
            });
        });

        suite('after features are switched off', getHarness => {
            const mock = new MockPfSense();

            it('leaves no controls that would be ignored', async function () {
                this.timeout(30000);
                mock.data = fixtureData();
                const port = await mock.start();
                const harness = getHarness();
                // what a run with CARP, network and services enabled left behind
                const control = { type: 'state', common: { name: 'x', type: 'boolean', role: 'button', read: false, write: true }, native: {} };
                const toggle = { type: 'state', common: { name: 'x', type: 'boolean', role: 'switch', read: true, write: true }, native: {} };
                await harness.objects.setObjectAsync('pfsense.0.carp.enabled', toggle);
                await harness.objects.setObjectAsync('pfsense.0.carp.maintenanceMode', toggle);
                await harness.objects.setObjectAsync('pfsense.0.devices.aa_bb_cc_00_00_01.wake', control);
                await harness.objects.setObjectAsync('pfsense.0.services.unbound.restart', control);
                await harness.changeAdapterConfig('pfsense', {
                    native: {
                        host: '127.0.0.1',
                        port,
                        tlsMode: 'fingerprint',
                        certFingerprint: CERT_FINGERPRINT,
                        apiKey: API_KEY,
                        allowServiceControl: true,
                        enableCarp: false,
                        enableNetwork: false,
                        enableServices: false,
                        presenceDevices: [{ enabled: true, name: 'Phone', mac: 'aa:bb:cc:00:00:01', interface: '' }],
                    },
                });
                await harness.startAdapterAndWait(true);
                const obj = id => harness.objects.getObjectAsync(`pfsense.0.${id}`);
                expect(await obj('services.unbound.restart')).to.equal(null);
                expect(await obj('devices.aa_bb_cc_00_00_01.wake')).to.equal(null);
                expect((await obj('carp.enabled')).common.write).to.equal(false);
                expect((await obj('carp.maintenanceMode')).common.write).to.equal(false);
            });

            after(() => mock.stop());
        });

        suite('with a wrong certificate fingerprint', getHarness => {
            const mock = new MockPfSense();

            it('never reports the connection as up', async function () {
                this.timeout(30000);
                mock.data = fixtureData();
                const port = await mock.start();
                const harness = getHarness();
                await harness.changeAdapterConfig('pfsense', {
                    native: {
                        host: '127.0.0.1',
                        port,
                        tlsMode: 'fingerprint',
                        certFingerprint: 'AA'.repeat(32),
                        apiKey: API_KEY,
                    },
                });
                await harness.startAdapterAndWait();
                // the first failures stay below the offline threshold; they must not count as a connection
                const end = Date.now() + 8000;
                while (Date.now() < end) {
                    const st = await harness.states.getStateAsync('pfsense.0.info.connection');
                    expect(st?.val, 'info.connection').to.not.equal(true);
                    await new Promise(r => setTimeout(r, 100));
                }
                expect(mock.requests).to.be.empty;
            });

            after(() => mock.stop());
        });

        suite('with read-only aliases', getHarness => {
            const mock = new MockPfSense();

            it('polls aliases and refuses both write commands by default', async function () {
                this.timeout(30000);
                mock.data = fixtureData();
                const port = await mock.start();
                const harness = getHarness();
                await harness.changeAdapterConfig('pfsense', {
                    native: {
                        host: '127.0.0.1',
                        port,
                        tlsMode: 'fingerprint',
                        certFingerprint: CERT_FINGERPRINT,
                        apiKey: API_KEY,
                        enableAliases: true,
                    },
                });
                await harness.startAdapterAndWait(true);
                await waitFor(async () => {
                    const entries = await harness.states.getStateAsync('pfsense.0.firewall.aliases.blocked_hosts.entries');
                    return entries?.val === '["10.9.0.150"]';
                });

                for (const command of ['aliasAddEntry', 'aliasRemoveEntry']) {
                    const entry = command === 'aliasAddEntry' ? '10.9.0.151' : '10.9.0.150';
                    const reply = await new Promise(resolve =>
                        harness.sendTo('pfsense.0', command, { alias: 'blocked_hosts', entry }, resolve),
                    );
                    expect(reply.error).to.include('Changing alias entries is not allowed');
                }
                expect(mock.calls('PATCH', '/api/v2/firewall/alias')).to.be.empty;
                expect(mock.calls('POST', '/api/v2/firewall/apply')).to.be.empty;
            });

            after(() => mock.stop());
        });
    },
});
