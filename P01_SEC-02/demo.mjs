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
import { createMessageChannel } from './message-channel.mjs';

const directory = mkdtempSync(join(tmpdir(), 'avatar-sec02-'));
const sockets = [];
let gateway;

function openssl(...args) {
    execFileSync('openssl', args, { cwd: directory, stdio: 'pipe' });
}

function issue(name, usage) {
    openssl('req', '-new', '-newkey', 'ed25519', '-noenc',
        '-keyout', name + '.key', '-out', name + '.csr', '-subj', '/CN=' + name);
    writeFileSync(join(directory, name + '.ext'),
        'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n' +
        'extendedKeyUsage=' + usage + '\n' +
        (usage === 'serverAuth' ? 'subjectAltName=DNS:' + name + '\n' : ''));
    openssl('x509', '-req', '-in', name + '.csr', '-CA', 'ca.pem',
        '-CAkey', 'ca.key', '-CAcreateserial', '-days', '1',
        '-out', name + '.pem', '-extfile', name + '.ext');
    return {
        key: readFileSync(join(directory, name + '.key')),
        cert: readFileSync(join(directory, name + '.pem')),
        ca: readFileSync(join(directory, 'ca.pem'))
    };
}

async function open(credentials) {
    const socket = await connectController(gateway.address().port, credentials);
    sockets.push(socket);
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

const command = 'READ TELEMETRY';
const telemetry = 'ALTITUDE=0;STATE=SIMULATED';

function decodePacket(encoded) {
    const packet = Buffer.from(encoded, 'base64');
    if (packet.toString('base64') !== encoded) throw new Error('Invalid packet encoding');
    return packet;
}

async function establish(credentials) {
    const connection = await open(credentials);
    assert.match(connection.socket.getEphemeralKeyInfo().name, /^X25519MLKEM768$/i);
    const challenge = await connection.read();
    assert.match(challenge, /^CHALLENGE [a-f0-9]{64}$/);
    connection.socket.write(challenge.replace('CHALLENGE', 'START') + '\n');
    assert.equal(await connection.read(), 'ESTABLISHED controller-01');
    return { ...connection, channel: createMessageChannel(connection.socket, 'controller') };
}

async function send(connection, packet) {
    connection.socket.write('DATA ' + packet.toString('base64') + '\n');
    return connection.read();
}

function readTelemetry(connection, reply) {
    assert.ok(reply.startsWith('DATA '), reply);
    return connection.channel.decrypt(decodePacket(reply.slice(5))).toString();
}

try {
    openssl('req', '-x509', '-newkey', 'ed25519', '-noenc', '-days', '1',
        '-keyout', 'ca.key', '-out', 'ca.pem', '-subj', '/CN=sec02-demo-ca',
        '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign');
    const controller = issue('controller-01', 'clientAuth');
    const identity = new X509Certificate(controller.cert).fingerprint256;
    gateway = await startGateway(
        issue('avatar-gateway.test', 'serverAuth'),
        new Map([[identity, { id: 'controller-01', role: 'controller' }]]),
        socket => {
            const channel = createMessageChannel(socket, 'gateway');
            return encoded => {
                const plaintext = channel.decrypt(decodePacket(encoded)).toString();
                assert.equal(plaintext, command);
                return 'DATA ' + channel.encrypt(telemetry).toString('base64');
            };
        }
    );

    const first = await establish(controller);
    const original = first.channel.encrypt(command);
    const tampered = Buffer.from(original);
    tampered[8] ^= 1;
    assert.equal(await send(first, tampered), 'DENIED PACKET');
    console.log('PASS  Modified ciphertext rejected over the socket');

    assert.equal(readTelemetry(first, await send(first, original)), telemetry);
    console.log('PASS  Encrypted command and encrypted telemetry completed a round trip');

    assert.equal(await send(first, original), 'DENIED PACKET');
    console.log('PASS  Replay of an accepted packet rejected');

    // Rekey by closing the old channel and authenticating a fresh TLS connection.
    const closed = once(first.socket, 'close');
    first.socket.end();
    await closed;
    const rotated = await establish(controller);
    assert.equal(rotated.socket.isSessionReused(), false);
    assert.equal(await send(rotated, original), 'DENIED PACKET');
    const fresh = rotated.channel.encrypt(command);
    assert.equal(fresh.readBigUInt64BE(), 0n);
    assert.notDeepEqual(fresh, original);
    assert.equal(readTelemetry(rotated, await send(rotated, fresh)), telemetry);
    console.log('PASS  Rekeyed connection rejected old ciphertext and accepted a fresh round trip');
} finally {
    for (const socket of sockets) socket.destroy();
    if (gateway) await new Promise(resolve => gateway.close(resolve));
    rmSync(directory, { recursive: true, force: true });
}
