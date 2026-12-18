'use strict';

// Node.js terminating TLS itself, with hybrid post-quantum key exchange where the runtime has it
// (Node.js 24 with OpenSSL 3.5). If a CDN or proxy terminates TLS for you, configure it there instead.
//
//   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
//     -subj "/CN=localhost" -keyout key.pem -out cert.pem
//   node examples/https-post-quantum.js
//   curl -k https://localhost:3443/

const https = require('node:https');
const fs = require('node:fs');
const ironwall = require('ironwall');

const wall = ironwall();

console.log('this runtime:', wall.pqStatus());

const server = https.createServer(
  wall.tls({
    key: fs.readFileSync(process.env.TLS_KEY || 'key.pem'),
    cert: fs.readFileSync(process.env.TLS_CERT || 'cert.pem')
    // pq: 'prefer' is the default: hybrid groups first, classical groups as fallback.
    // pq: 'require' refuses clients without post-quantum key exchange. pq: 'off' changes nothing.
  }),
  (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    // Protocol and cipher. Node.js does not tell a server which key-exchange group was used; to see it,
    // connect with a Node.js 24 client and read socket.getEphemeralKeyInfo(): { name: 'X25519MLKEM768' }.
    res.end(JSON.stringify(wall.tlsInfo(req)));
  }
);

wall.attach(server);
server.listen(Number(process.env.PORT) || 3443, () => console.log('listening on https://localhost:' + server.address().port));
