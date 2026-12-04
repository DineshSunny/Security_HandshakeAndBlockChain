# Final Project — Tamper-Evident Logging and Blockchain Anchoring

This demo anchors two batches of synthetic telemetry on a local Ethereum
chain. The contract stores the batch identifier, Merkle root, and record
count. The original telemetry stays off-chain.

## Run in Codespaces

From the repository root:

```bash
cd FINAL_SEC-04
npm ci
npm test
```

For subsequent runs, use `npm test` from the same folder. Each run starts
a fresh local chain, so addresses and transaction hashes can change.

## How verification works

1. Preserve the exact UTF-8 log lines and their order.
2. Hash each line with SHA-256 using a `0x00` prefix. Hash each pair of child
   digests with a `0x01` prefix. Carry an unpaired node forward unchanged.
3. Submit the batch ID, Merkle root, and record count to the Solidity
   contract. Only the publisher can anchor a batch, and each batch ID
   can be anchored once.
4. Read the on-chain commitment and recompute the root from the supplied
   records. The batch passes verification when its count and root match.
5. Modify one historical record and verify that the changed batch fails.

A mismatch detects a changed batch. It does not identify the specific
line that changed or establish whether the original telemetry was accurate.

## Source files

- `TelemetryAnchor.sol` stores commitments and enforces publisher permissions.
- `merkle.cjs` builds Merkle roots and verifies batches using read-only access.
- `demo.cjs` deploys the contract, anchors two batches, and runs the checks.