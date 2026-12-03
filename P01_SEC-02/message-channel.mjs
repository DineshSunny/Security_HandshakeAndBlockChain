// Author: Dinesh Seveti
import { createCipheriv, createDecipheriv } from 'node:crypto';

const initializedSockets = new WeakSet();
const tagBytes = 16;
const headerBytes = 8;
// Rekey with a fresh SEC-01 handshake before this per-direction limit.
const packetLimit = 1n << 20n;
const maxPlaintextBytes = 2048;

function nonceFor(sequence) {
    const nonce = Buffer.alloc(12);
    nonce.writeBigUInt64BE(sequence, 4);
    return nonce;
}

// Give each direction its own key from the authenticated TLS connection.
export function createMessageChannel(socket, role) {
    if (!socket.authorized || socket.getProtocol() !== 'TLSv1.3') {
        throw new Error('An authenticated TLS 1.3 connection is required');
    }
    if (role !== 'controller' && role !== 'gateway') {
        throw new Error('Unknown channel role');
    }
    if (initializedSockets.has(socket)) throw new Error('Message channel already initialized');
    const controllerKey = socket.exportKeyingMaterial(32, 'EXPORTER-Avatar-SEC02-controller');
    const gatewayKey = socket.exportKeyingMaterial(32, 'EXPORTER-Avatar-SEC02-gateway');
    initializedSockets.add(socket);
    return role === 'controller'
        ? createPacketCodec(controllerKey, gatewayKey)
        : createPacketCodec(gatewayKey, controllerKey);
}

// Each instance owns its counters. Use one per endpoint per TLS connection.
function createPacketCodec(sendKey, receiveKey) {
    let sendSequence = 0n;
    let receiveSequence = 0n;
    return {
        encrypt(message) {
            if (sendSequence >= packetLimit) throw new Error('Rekey required');
            const plaintext = Buffer.from(message);
            if (plaintext.length > maxPlaintextBytes) throw new Error('Message too large');
            const nonce = nonceFor(sendSequence++);
            const header = nonce.subarray(4);
            const cipher = createCipheriv('aes-256-gcm', sendKey, nonce);
            cipher.setAAD(header);
            const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
            return Buffer.concat([header, ciphertext, cipher.getAuthTag()]);
        },

        decrypt(packet) {
            if (receiveSequence >= packetLimit) throw new Error('Rekey required');
            if (packet.length < headerBytes + tagBytes ||
                packet.length > headerBytes + maxPlaintextBytes + tagBytes) {
                throw new Error('Invalid packet length');
            }
            const header = packet.subarray(0, headerBytes);
            const sequence = header.readBigUInt64BE();
            if (sequence !== receiveSequence) throw new Error('Unexpected sequence');

            const decipher = createDecipheriv('aes-256-gcm', receiveKey, nonceFor(sequence));
            decipher.setAAD(header);
            decipher.setAuthTag(packet.subarray(-tagBytes));
            const plaintext = Buffer.concat([
                decipher.update(packet.subarray(headerBytes, -tagBytes)),
                decipher.final()
            ]);
            // Only advance after the entire packet authenticates.
            receiveSequence++;
            return plaintext;
        }
    };
}
