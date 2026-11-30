import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { rateLimit } from 'express-rate-limit';
import pinoHttp from 'pino-http';
import mongoose from 'mongoose';
import { errorHandler, HttpError } from './errors.js';
import { listImages, dashboardStats } from './dashboard.js';
import { parseScanRequest, ingestScan } from './scan.js';
import { exportCycloneDx, imageSbom, sbomSummary } from './sbom.js';

export function createApp(config, logger) {
  const app = express();
  app.disable('x-powered-by');
  app.use(pinoHttp({
    logger,
    redact: ['req.headers.authorization', 'req.headers.cookie', 'res.headers["set-cookie"]'],
  }));
  app.use(helmet());
  app.use(cors({ origin: config.CLIENT_ORIGIN }));
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (req, res) => {
    const ready = mongoose.connection.readyState === 1;
    res.status(ready ? 200 : 503).json({ status: ready ? 'ok' : 'unavailable' });
  });
  app.use('/api', (req, res, next) => {
    if (mongoose.connection.readyState !== 1) {
      return next(new HttpError(503, 'DATABASE_UNAVAILABLE', 'The database is unavailable.'));
    }
    next();
  });
  app.get('/api/dashboard/stats', async (req, res) => {
    res.json(await dashboardStats());
  });
  app.get('/api/images', async (req, res) => {
    res.json({ images: await listImages() });
  });
  app.get('/api/sbom/summary', async (req, res) => {
    res.json(await sbomSummary());
  });
  app.get('/api/images/:id/sbom', async (req, res) => {
    res.json(await imageSbom(req.params.id));
  });
  app.get('/api/images/:id/sbom/export', async (req, res) => {
    const bom = await exportCycloneDx(req.params.id);
    const label = `${bom.metadata.component.name}-${bom.metadata.component.version}`.replace(/[^\w.-]+/g, '_');
    res.set('Content-Disposition', `attachment; filename="${label}.cdx.json"`);
    res.json(bom);
  });
  app.post('/api/scan/simulate', rateLimit({
    windowMs: 60_000,
    limit: config.SCAN_RATE_LIMIT,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler: (req, res, next) => next(
      new HttpError(429, 'RATE_LIMITED', 'Too many scans. Retry after the rate-limit window.'),
    ),
  }), async (req, res) => {
    const input = parseScanRequest(req.body ?? {});
    res.status(200).json(await ingestScan(input));
  });
  app.use((req, res, next) => {
    next(new HttpError(404, 'NOT_FOUND', 'API endpoint not found.'));
  });
  app.use(errorHandler);
  return app;
}
