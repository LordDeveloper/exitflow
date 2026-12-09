import { createServer } from 'vite';

const server = await createServer({ server: { host: '127.0.0.1', port: 4173, strictPort: true } });
await server.listen();
console.log('Browser regression server ready');
