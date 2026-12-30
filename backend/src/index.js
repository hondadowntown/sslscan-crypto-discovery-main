import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import cors from 'cors';
import express from 'express';
import apiRoutes from './routes/api.js';
import workerRoutes from './routes/worker.js';
import spectropayRoutes, { SPECTROPAY_DIR } from './routes/spectropay.js';
import { ensureSchema } from './db.js';
import { globalErrorHandler } from './services/httpErrors.js';
import { startScheduleRunner } from './services/scheduleRunner.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const port = Number(process.env.PORT || 8000);

app.use(
  cors({
    origin: [
      'https://zeno.vestoncore.com',
      'https://vestoncore.com',
      // Previous host, still allowed.
      'https://zenopqc.com',
      'https://www.zenopqc.com',
      'http://localhost:5173',
      'http://127.0.0.1:5173',
    ],
  })
);
// Before the JSON parser below: SpectroPay reads its own, larger request bodies.
app.use(['/api/sp', '/zeno/api/sp', '/zeno2/api/sp', '/ssl/api/sp'], spectropayRoutes);
app.use(express.json({ limit: '15mb' }));

// Section 28: Strict HTTP Security Headers (Encryption-in-Transit / CSP / Anti-Clickjacking)
app.use((_req, res, next) => {
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy', "default-src 'self' 'unsafe-inline' data: blob: https://zenopqc.com https://www.zenopqc.com https://vestoncore.com https://zeno.vestoncore.com;");
  next();
});

// Support root (/api/...), cPanel subpaths (/zeno/api/..., /zeno2/api/...), and stripped Passenger base path (/...)
app.use(['/api/worker', '/zeno/api/worker', '/zeno2/api/worker', '/ssl/api/worker', '/worker'], workerRoutes);
app.use(['/api', '/zeno/api', '/zeno2/api', '/ssl/api'], apiRoutes);

// The SpectroPay page, when built for this app (npm run build:embedded in Zeno-SpectroPay).
app.use('/app', express.static(path.join(SPECTROPAY_DIR, 'frontend/dist-app')));

const frontendDist = path.resolve(__dirname, '../../frontend/dist');
if (fs.existsSync(frontendDist)) {
  app.use(express.static(frontendDist));
  // Clean URLs: a browser page load of an app path (/history, /assets …) gets the app, not the
  // API route of the same name that is also mounted at the root.
  app.get(/^\/(?!api\/|zeno|ssl)/, (req, res, next) => (req.accepts(['json', 'html']) === 'html' ? res.sendFile(path.join(frontendDist, 'index.html')) : next()));
}

app.use('/', apiRoutes);

app.get(['/', '/zeno', '/zeno/api', '/zeno2', '/zeno2/api', '/ssl', '/ssl/api'], (_req, res) => {
  if (fs.existsSync(frontendDist)) {
    return res.sendFile(path.join(frontendDist, 'index.html'));
  }
  res.status(200).json({
    status: 'ok',
    service: 'SSLScan Node.js API',
    api_base: 'https://vestoncore.com/zeno/api',
    frontend_url: 'https://zeno.vestoncore.com/',
  });
});

if (fs.existsSync(frontendDist)) {
  app.get('*', (req, res, next) => {
    if (
      req.path.startsWith('/api/') ||
      req.path.startsWith('/zeno/api/') ||
      req.path.startsWith('/zeno2/api/') ||
      req.path.startsWith('/ssl/api/')
    ) {
      return next();
    }
    res.sendFile(path.join(frontendDist, 'index.html'));
  });
}

app.use(globalErrorHandler);

app.listen(port, () => {
  console.log(`SSLScan Node.js API listening on http://0.0.0.0:${port}`);
});

ensureSchema()
  .then(() => {
    console.log(`MySQL schema verified for database: ${process.env.DB_NAME || 'ssl_app'}`);
    startScheduleRunner();
  })
  .catch((err) => {
    console.error('MySQL initialization warning:', err.message);
  });
