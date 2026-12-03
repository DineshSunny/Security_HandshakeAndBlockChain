// Author: Dinesh Seveti
const assert = require('node:assert/strict');
const fs = require('node:fs');
const ganache = require('ganache');
const solc = require('solc');
const { BrowserProvider, ContractFactory, ZeroHash, id } = require('ethers');

async function run() {
    const source = fs.readFileSync('DeviceRegistry.sol', 'utf8');
    const result = JSON.parse(solc.compile(JSON.stringify({
        language: 'Solidity',
        sources: { 'DeviceRegistry.sol': { content: source } },
        settings: { evmVersion: 'shanghai', outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } } }
    })));
    const errors = (result.errors || []).filter(error => error.severity === 'error');
    assert.equal(errors.length, 0, errors.map(error => error.formattedMessage).join('\n'));
    console.log('PASS  Solidity compiled for the local EVM');

    const chain = ganache.provider({ logging: { quiet: true } });
    try {
        const provider = new BrowserProvider(chain);
        const admin = await provider.getSigner(0);
        const visitor = await provider.getSigner(1);
        const { abi, evm } = result.contracts['DeviceRegistry.sol'].DeviceRegistry;
        const registry = await new ContractFactory(abi, evm.bytecode.object, admin).deploy();
        await registry.waitForDeployment();
        assert.equal(await registry.administrator(), await admin.getAddress());
        console.log('PASS  Registry deployed with the first local account as administrator');

        console.log('Registry contract:', await registry.getAddress());

        const deviceId = id('controller-01');
        const reference = id('public-demo-key-reference');
        const controller = 1;
        const gateway = 2;
        const authorized = () => registry.isAuthorized(deviceId, reference, controller);

        assert.equal(await authorized(), false);
        await assert.rejects(registry.register.staticCall(ZeroHash, reference, controller));
        await assert.rejects(registry.connect(visitor).register.staticCall(deviceId, reference, controller));
        console.log('PASS  Unknown device denied, invalid ID rejected, visitor cannot register');

        const registration = await (await registry.register(deviceId, reference, controller)).wait();
        console.log('Registration transaction:', registration.hash);
        assert.equal(await authorized(), true);
        const device = await registry.devices(deviceId);
        assert.deepEqual([...device], [reference, 1n, 1n]);
        console.log('PASS  Registered controller is active and authorized');

        assert.equal(await registry.isAuthorized(deviceId, reference, gateway), false);
        assert.equal(await registry.isAuthorized(deviceId, id('wrong-reference'), controller), false);
        await assert.rejects(registry.register.staticCall(deviceId, reference, controller));
        await assert.rejects(registry.connect(visitor).revoke.staticCall(deviceId));
        console.log('PASS  Wrong role and reference denied, duplicate and visitor revocation rejected');

        const revocation = await (await registry.revoke(deviceId)).wait();
        console.log('Revocation transaction:', revocation.hash);
        assert.equal((await registry.devices(deviceId)).status, 2n);
        assert.equal(await authorized(), false);
        await assert.rejects(registry.register.staticCall(deviceId, reference, controller));
        console.log('PASS  Revoked device denied and cannot be re-registered');
    } finally {
        await chain.disconnect();
    }
}

run().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
