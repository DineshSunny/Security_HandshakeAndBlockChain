// Author: Dinesh Seveti
const { createHash } = require('node:crypto');

function sha256(prefix, ...chunks) {
    const hash = createHash('sha256').update(Buffer.from([prefix]));
    for (const chunk of chunks) hash.update(chunk);
    return hash.digest();
}

// Commit to the exact UTF-8 log lines in order. Distinct prefixes
// distinguish record hashes from internal tree nodes.
function merkleRoot(records) {
    if (records.length === 0) throw new Error('Cannot anchor an empty batch');

    let level = records.map(record => sha256(0, Buffer.from(record, 'utf8')));

    while (level.length > 1) {
        const parents = [];

        for (let i = 0; i < level.length; i += 2) {
            const left = level[i];
            const right = level[i + 1];

            // Carry an unpaired node forward unchanged.
            parents.push(right ? sha256(1, left, right) : left);
        }

        level = parents;
    }

    return '0x' + level[0].toString('hex');
}

// The verifier reads the commitment and recomputes the root off-chain.
async function verifyBatch(reader, batchId, records) {
    const { root, recordCount } = await reader.commitments(batchId);

    return recordCount > 0n &&
        recordCount === BigInt(records.length) &&
        root === merkleRoot(records);
}

module.exports = { merkleRoot, verifyBatch };