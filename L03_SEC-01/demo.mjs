// Author: Dinesh Seveti
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { connectController, startGateway } from './handshake.mjs';

// Keep temporary test credentials outside the repository.
const directory = mkdtempSync(join(tmpdir(), 'avatar-sec01-'));
const sockets = [];
let gateway;

function openssl(...args) {
    execFileSync('openssl', args, { cwd: directory, stdio: 'pipe' });
}

function issue(name, usage, caName = 'ca') {
    // Ed25519 authenticates the peers. ML-KEM contributes to TLS key establishment.
    openssl(
        'req', '-new', '-newkey', 'ed25519', '-noenc',
        '-keyout', name + '.key',
        '-out', name + '.csr',
        '-subj', '/CN=' + name
    );

    writeFileSync(
        join(directory, name + '.ext'),
        'basicConstraints=critical,CA:FALSE\n' +
        'keyUsage=critical,digitalSignature\n' +
        'extendedKeyUsage=' + usage + '\n' +
        (usage === 'serverAuth' ? 'subjectAltName=DNS:' + name + '\n' : '')
    );

    openssl(
        'x509', '-req',
        '-in', name + '.csr',
        '-CA', caName + '.pem',
        '-CAkey', caName + '.key',
        '-CAcreateserial',
        '-days', '1',
        '-out', name + '.pem',
        '-extfile', name + '.ext'
    );

    return {
        key: readFileSync(join(directory, name + '.key')),
        cert: readFileSync(join(directory, name + '.pem')),
        ca: readFileSync(join(directory, 'ca.pem'))
    };
}

async function open(credentials) {
    const socket = await connectController(gateway.address().port, credentials);
    sockets.push(socket);

    // Read complete protocol lines even when TLS splits them across chunks.
    const reader = createInterface({ input: socket });
    const lines = reader[Symbol.asyncIterator]();
    await once(socket, 'secureConnect');

    return {
        socket,
        async read() {
            const line = await lines.next();
            assert.equal(line.done, false, 'Expected a gateway response');
            return line.value;
        }
    };
}

try {
    // The second certificate authority is used to test rejection.
    for (const caName of ['ca', 'untrusted']) {
        openssl(
            'req', '-x509', '-newkey', 'ed25519', '-noenc', '-days', '1',
            '-keyout', caName + '.key',
            '-out', caName + '.pem',
            '-subj', '/CN=' + caName,
            '-addext', 'basicConstraints=critical,CA:TRUE',
            '-addext', 'keyUsage=critical,keyCertSign'
        );
    }

    const controller = issue('controller-01', 'clientAuth');
    const unknown = issue('unknown-controller', 'clientAuth');
    const untrusted = issue('untrusted-controller', 'clientAuth', 'untrusted');

    // Only controller-01 appears in the gateway's device allowlist.
    const identity = new X509Certificate(controller.cert).fingerprint256;
    gateway = await startGateway(
        issue('avatar-gateway.test', 'serverAuth'),
        new Map([[identity, { id: 'controller-01', role: 'controller' }]])
    );

    // Verify the TLS version and the key exchange group actually negotiated.
    const first = await open(controller);
    assert.equal(first.socket.getProtocol(), 'TLSv1.3');
    assert.equal(first.socket.authorized, true);
    const group = first.socket.getEphemeralKeyInfo().name;
    assert.match(group, /^X25519MLKEM768$/i);

    const challenge = await first.read();
    assert.match(challenge, /^CHALLENGE [a-f0-9]{64}$/);
    console.log('PASS  Gateway certificate verified and TLS 1.3 negotiated ' + group);

    // Show the application messages exchanged inside the TLS connection.
    console.log('[Gateway -> Controller] ' + challenge);
    const start = challenge.replace('CHALLENGE', 'START');
    console.log('[Controller -> Gateway] ' + start);
    first.socket.write(start + '\n');

    const accepted = await first.read();
    assert.equal(accepted, 'ESTABLISHED controller-01');
    console.log('[Gateway -> Controller] ' + accepted);
    console.log('PASS  Registered controller authenticated and established a session');

    // Replay the same response after the gateway consumes the challenge.
    console.log('\n[Controller -> Gateway, replay] ' + start);
    first.socket.write(start + '\n');
    const rejected = await first.read();
    assert.equal(rejected, 'DENIED CHALLENGE');
    console.log('[Gateway -> Controller] ' + rejected);
    console.log('PASS  Reuse of a consumed challenge was rejected');

    // Open a second connection and try the response from the first connection.
    const second = await open(controller);
    const freshChallenge = await second.read();
    assert.match(freshChallenge, /^CHALLENGE [a-f0-9]{64}$/);
    assert.notEqual(freshChallenge, challenge);
    console.log('\n[Gateway -> Controller, new connection] ' + freshChallenge);
    console.log('[Controller -> Gateway, old response] ' + start);
    second.socket.write(start + '\n');

    const rejectedAgain = await second.read();
    assert.equal(rejectedAgain, 'DENIED CHALLENGE');
    console.log('[Gateway -> Controller] ' + rejectedAgain);
    console.log('PASS  A replay on a different TLS connection was rejected\n');

    // A certificate from the trusted CA still needs a registered identity.
    const outsider = await open(unknown);
    assert.equal(await outsider.read(), 'DENIED IDENTITY');
    console.log('PASS  A trusted certificate without a device registration was denied');

    await assert.rejects(async () => {
        const outsideCA = await open(untrusted);
        await outsideCA.read();
    }, /certificate|alert|reset|gateway response/i);
    console.log('PASS  A controller certificate signed by an untrusted CA was denied');
} finally {
    // Close connections and remove the temporary test credentials.
    for (const socket of sockets) socket.destroy();
    if (gateway) await new Promise(resolve => gateway.close(resolve));
    rmSync(directory, { recursive: true, force: true });
}
