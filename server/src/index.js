import mongoose from 'mongoose';
import pino from 'pino';
import { loadConfig } from './config.js';
import { createApp } from './app.js';
import { ContainerImage } from './models/ContainerImage.js';
import { VulnerabilityFinding } from './models/VulnerabilityFinding.js';
import { SbomComponent } from './models/SbomComponent.js';

let logger = pino();
let server;

try {
  const config = loadConfig();
  logger = pino({ level: config.LOG_LEVEL });
  mongoose.set('bufferCommands', false);
  await mongoose.connect(config.MONGODB_URI, { serverSelectionTimeoutMS: 5000 });
  const topology = await mongoose.connection.db.admin().command({ hello: 1 });
  if (!topology.setName && topology.msg !== 'isdbgrid') {
    throw new Error('MongoDB must be a replica set or sharded cluster for atomic scan transactions.');
  }
  await Promise.all([ContainerImage.init(), VulnerabilityFinding.init(), SbomComponent.init()]);
  mongoose.connection.on('error', (err) => logger.error({ err }, 'MongoDB connection error'));
  mongoose.connection.on('disconnected', () => logger.warn('MongoDB disconnected'));

  server = createApp(config, logger).listen(config.PORT, config.HOST, () => {
    logger.info({ host: config.HOST, port: config.PORT }, 'Container Security API listening');
  });
  server.on('error', async (err) => {
    logger.fatal({ err }, 'HTTP server failed');
    await mongoose.disconnect();
    process.exitCode = 1;
  });
} catch (err) {
  logger.fatal({ err }, 'Server startup failed');
  await mongoose.disconnect();
  process.exitCode = 1;
}

let shuttingDown = false;
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  logger.info({ signal }, 'Shutting down');
  const deadline = setTimeout(() => {
    logger.fatal('Graceful shutdown timed out');
    process.exit(1);
  }, 10_000);
  deadline.unref();
  try {
    if (server?.listening) {
      await new Promise((resolve, reject) => server.close((err) => err ? reject(err) : resolve()));
    }
    await mongoose.disconnect();
  } catch (err) {
    logger.error({ err }, 'Graceful shutdown failed');
    process.exitCode = 1;
  } finally {
    clearTimeout(deadline);
  }
}

process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));
