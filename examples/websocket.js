'use strict';

// A "ws" server behind ironwall: the handshake is checked like any request (plus an origin check),
// every text message is inspected, and size, rate and connection limits apply.
//   npm install ws
//   node examples/websocket.js

const http = require('node:http');
const { WebSocketServer } = require('ws');
const ironwall = require('ironwall');

const wall = ironwall({
  websocket: {
    origins: ['https://app.example.com'], // browsers on other sites may not open a socket; default: this site only
    maxMessageBytes: '64kb',
    messages: 60, window: '10s',          // per address
    maxConnectionsPerIp: 10
  }
});

const server = http.createServer((req, res) => res.end('this is a WebSocket server\n'));
wall.attach(server);

const wss = wall.ws(new WebSocketServer({ server }));

wss.on('connection', (ws) => {
  ws.on('message', (data) => {
    // Messages that reach this point passed inspection.
    ws.send('echo: ' + data.toString());
  });
});

wall.on('block', (e) => console.log('refused:', e.reason, 'from', e.ip));
server.listen(Number(process.env.PORT) || 3000, () => console.log('listening on ws://localhost:' + server.address().port));
