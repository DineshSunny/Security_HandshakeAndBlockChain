// Author: Dinesh Seveti
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const ganache = require('ganache');
const solc = require('solc');
const { BrowserProvider, ContractFactory } = require('ethers');
const { merkleRoot, verifyBatch } = require('./merkle.cjs');

function compileContract() {
    const file = 'TelemetryAnchor.sol';

    const result = JSON.parse(solc.compile(JSON.stringify({
        language: 'Solidity',
        sources: {
            [file]: { content: readFileSync(join(__dirname, file), 'utf8') }
        },
        settings: {
            evmVersion: 'shanghai',
            outputSelection: {
                '*': { '*': ['abi', 'evm.bytecode.object'] }
            }
        }
    })));

    const errors = (result.errors || []).filter(error => error.severity === 'error');
    assert.equal(errors.length, 0, errors.map(error => error.formattedMessage).join('\n'));

    return result.contracts[file].TelemetryAnchor;
}

async function run() {
    const { abi, evm } = compileContract();
    const chain = ganache.provider({ logging: { quiet: true } });

    try {
        const provider = new BrowserProvider(chain);
        const publisher = await provider.getSigner(0);
        const visitor = await provider.getSigner(1);

        const anchor = await new ContractFactory(
            abi,
            evm.bytecode.object,
            publisher
        ).deploy();

        await anchor.waitForDeployment();

        // Verification uses read access without a signing account.
        const reader = anchor.connect(provider);
        console.log('Anchor contract:', await anchor.getAddress());

        const batches = [
            ['12:00:01 HEIGHT=10', '12:00:02 HEIGHT=12', '12:00:03 HEIGHT=11'],
            ['12:01:01 HEIGHT=11', '12:01:02 HEIGHT=9']
        ];
        const firstRoot = merkleRoot(batches[0]);

        // Anchor two batches representing successive collection windows.
        for (const [index, records] of batches.entries()) {
            const batchId = index + 1;
            const root = merkleRoot(records);

            const receipt = await (
                await anchor.anchor(batchId, root, records.length)
            ).wait();

            console.log('Batch', batchId, 'Merkle root:', root);
            console.log('Anchor transaction:', receipt.hash);
            assert.equal(await verifyBatch(reader, batchId, records), true);
        }

        console.log('PASS  Both original batches verified against their on-chain roots');

        // Change a historical record after anchoring its original batch.
        const changed = [...batches[0]];
        changed[1] = '12:00:02 HEIGHT=99';

        assert.equal(await verifyBatch(reader, 1, changed), false);
        console.log('PASS  Modified historical record failed verification');

        assert.equal(await verifyBatch(reader, 1, [...batches[0]].reverse()), false);
        assert.equal(await verifyBatch(reader, 1, batches[0].slice(1)), false);
        assert.equal(await verifyBatch(reader, 99, batches[0]), false);
        console.log('PASS  Reordered, incomplete, and unanchored batches were rejected');

        // Check that neither the publisher nor a visitor can replace an anchor.
        await assert.rejects(anchor.anchor.staticCall(1, firstRoot, 3));
        await assert.rejects(anchor.connect(visitor).anchor.staticCall(3, firstRoot, 3));
        assert.equal(await verifyBatch(reader, 1, batches[0]), true);
        console.log('PASS  Existing roots cannot be overwritten and only the publisher can anchor');
    } finally {
        await chain.disconnect();
    }
}

run().catch(error => {
    console.error(error);
    process.exitCode = 1;
});