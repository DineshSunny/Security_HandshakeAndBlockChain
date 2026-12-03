// Author: Dinesh Seveti
import tls from 'node:tls';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';

// Require TLS 1.3 and a hybrid key exchange that combines X25519
// with ML-KEM-768. TLS derives and manages the session traffic keys.
const tlsOptions = {
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    ecdhCurve: 'X25519MLKEM768'
};

export async function startGateway(credentials, devices) {
    const server = tls.createServer({
        ...tlsOptions,
        ...credentials,
        requestCert: true,
        rejectUnauthorized: true
    }, socket => {
        socket.on('error', () => socket.destroy());
        socket.setTimeout(5000, () => socket.destroy());

        // TLS has validated the client certificate. The allowlist ties
        // that certificate to a registered device ID and role.
        const fingerprint = socket.getPeerCertificate().fingerprint256;
        const device = devices.get(fingerprint);

        if (device?.role !== 'controller') {
            socket.end('DENIED IDENTITY\n');
            return;
        }

        // Create a fresh challenge for this connection. The controller
        // must return it over the authenticated TLS channel.
        let challenge = randomBytes(32).toString('hex');
        let pending = '';

        socket.setEncoding('utf8');
        socket.write(`CHALLENGE ${challenge}\n`);

        socket.on('data', chunk => {
            // A TLS read can contain a partial line or several lines.
            pending += chunk;
            let newline = pending.indexOf('\n');

            while (newline !== -1) {
                const request = pending.slice(0, newline);
                pending = pending.slice(newline + 1);

                if (challenge && request === `START ${challenge}`) {
                    // Consume the challenge before accepting the session.
                    // A repeat of this request will fail.
                    challenge = null;
                    socket.write(`ESTABLISHED ${device.id}\n`);
                } else {
                    socket.end('DENIED CHALLENGE\n');
                    return;
                }

                newline = pending.indexOf('\n');
            }

            // A valid START line has 70 characters before its newline.
            if (pending.length > 70) socket.destroy();
        });
    });

    // Bind to localhost and let the OS choose an available port.
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    return server;
}

export async function connectController(port, credentials) {
    const socket = tls.connect({
        ...tlsOptions,
        ...credentials,
        port,
        host: '127.0.0.1',
        // Verify the gateway's certificate against this DNS identity.
        servername: 'avatar-gateway.test',
        rejectUnauthorized: true
    });

    socket.setTimeout(5000, () => {
        socket.destroy(new Error('Handshake timed out'));
    });

    return socket;
}