# SEC-03 Midterm device registry

Run these commands from this folder in Codespaces:

```sh
npm ci
npm test
```

Node.js runs the demo, solc compiles the Solidity contract, ethers submits
transactions, and Ganache runs a fresh local Ethereum chain in memory.
The demo prints the contract address and the registration and revocation
transaction hashes. No wallet setup or public blockchain is needed.

The deployment account is the registry administrator. It registers
controller-01 with a synthetic public-key reference and the Controller role.
An authorization query returns true only if the record is active and both
the role and public-key reference match. Revocation keeps the record and
makes later queries return false.

The tests also cover unknown device IDs, invalid registration, incorrect
roles and references, duplicate registration, and calls to change the
registry from an account other than the administrator. The registry records
authorization status. A device's proof of key possession belongs to the
SEC-01 handshake. No private keys or telemetry are stored in the contract.
