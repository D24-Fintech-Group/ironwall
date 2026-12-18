'use strict';

// Fastify.
//   npm install fastify
//   node examples/fastify.js

const fastify = require('fastify')({ logger: false });
const ironwall = require('ironwall');

const wall = ironwall();

fastify.register(wall.fastify);
// Equivalent, and it also covers WebSocket upgrades and connection limits:
//   wall.attach(fastify.server);

fastify.get('/', async () => ({ hello: 'world' }));
fastify.post('/api/items', async (request) => ({ received: request.body }));

fastify.listen({ port: Number(process.env.PORT) || 3000 }).then((address) => console.log('listening on', address));
