// Author: Dinesh Seveti
import tls from 'node:tls';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';

const tlsOptions = {
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    ecdhCurve: 'X25519MLKEM768'
};

export async function startGateway(credentials, devices, onEstablished) {
    const server = tls.createServer({
        ...tlsOptions,
        ...credentials,
        requestCert: true,
        rejectUnauthorized: true
    }, socket => {
        socket.on('error', () => socket.destroy());
        socket.setTimeout(5000, () => socket.destroy());

        const fingerprint = socket.getPeerCertificate().fingerprint256;
        const device = devices.get(fingerprint);
        if (device?.role !== 'controller') {
            socket.end('DENIED IDENTITY\n');
            return;
        }

        let challenge = randomBytes(32).toString('hex');
        let pending = '';
        let handleMessage;
        socket.write(`CHALLENGE ${challenge}\n`);
        socket.setEncoding('utf8');
        socket.on('data', chunk => {
            pending += chunk;
            let newline = pending.indexOf('\n');
            while (newline !== -1) {
                const maxLine = handleMessage ? 4096 : 70;
                if (newline > maxLine) {
                    socket.destroy();
                    return;
                }
                const request = pending.slice(0, newline);
                pending = pending.slice(newline + 1);
                if (challenge && request === `START ${challenge}`) {
                    challenge = null;
                    try {
                        handleMessage = onEstablished?.(socket);
                    } catch {
                        socket.destroy();
                        return;
                    }
                    socket.write(`ESTABLISHED ${device.id}\n`);
                } else if (handleMessage && request.startsWith('DATA ')) {
                    try {
                        socket.write(handleMessage(request.slice(5)) + '\n');
                    } catch {
                        socket.write('DENIED PACKET\n');
                    }
                } else {
                    socket.end('DENIED CHALLENGE\n');
                    return;
                }
                newline = pending.indexOf('\n');
            }
            if (pending.length > (handleMessage ? 4096 : 70)) socket.destroy();
        });
    });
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
        servername: 'avatar-gateway.test',
        rejectUnauthorized: true
    });
    socket.setTimeout(5000, () => socket.destroy(new Error('Handshake timed out')));
    return socket;
}
