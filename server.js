import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { createAcesRouter } from './aces.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

const rawPort = Number(process.env.PORT);
const defaultPort = Number(process.env.DEFAULT_APP_PORT) || 3000;
const nginxPort = Number(process.env.NGINX_PORT);
const PORT =
  Number.isFinite(rawPort) && rawPort > 0 && rawPort !== nginxPort
    ? rawPort
    : defaultPort;
const HOST = '0.0.0.0';
const PUBLIC_DIR = path.join(__dirname, 'html');

app.use(express.json({ limit: '64kb' }));

// Return clean JSON error on malformed request bodies
app.use((err, _req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ ok: false, code: 'invalid_json', error: 'Invalid JSON payload.' });
  }
  return next(err);
});

// Mount ACES backend API at /api
app.use('/api', createAcesRouter());

app.use(
  express.static(PUBLIC_DIR, {
    dotfiles: 'ignore',
    extensions: ['html'],
  })
);

process.on('unhandledRejection', (reason) => {
  console.error('[SERVER] Unhandled rejection:', reason);
});

process.on('uncaughtException', (err) => {
  console.error('[SERVER] Uncaught exception:', err);
  process.exit(1);
});

app.listen(PORT, HOST, (err) => {
  if (err) {
    console.error(`Failed to start Nyrakon site on http://${HOST}:${PORT}:`, err);
    process.exit(1);
  }
  console.log(`Nyrakon site listening on http://${HOST}:${PORT}`);
});
