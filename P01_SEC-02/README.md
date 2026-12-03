# SEC-02 Authenticated encryption and session keys

Run `node demo.mjs` from the SEC-02 folder. The demo uses Node.js with the
`X25519MLKEM768` TLS group and the OpenSSL CLI for temporary certificates.

The registered controller completes the SEC-01 mutual TLS handshake and
challenge. The controller and gateway then derive separate AES-256-GCM keys
for commands and telemetry using distinct TLS exporter labels.

Each packet holds an eight-byte sequence number, ciphertext, and a 16-byte
authentication tag. The sequence number is authenticated as associated data
and forms the last eight bytes of a 12-byte nonce. The first four nonce bytes
are zero. Each direction has its own key and counter. The receiver accepts
only the next authenticated packet, so a failed tag check leaves the counter
unchanged and accepted ciphertext cannot be replayed.

The demo rekeys by closing the existing socket and completing a fresh SEC-01
handshake without TLS resumption. Both directions then derive fresh keys and
start their counters at zero. Each direction caps a key at 2^20 packets and
each plaintext at 2,048 bytes. The demo exercises a reconnect explicitly.
An application should arrange a fresh connection before the packet cap.
Credentials are temporary and application keys stay in process memory.
