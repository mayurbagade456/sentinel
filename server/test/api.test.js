import { after, before, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import mongoose from 'mongoose';
import { MongoMemoryReplSet } from 'mongodb-memory-server';
import request from 'supertest';
import pino from 'pino';
import { createApp } from '../src/app.js';
import { ContainerImage } from '../src/models/ContainerImage.js';
import { VulnerabilityFinding } from '../src/models/VulnerabilityFinding.js';
import { SbomComponent } from '../src/models/SbomComponent.js';
import { simulatedReport } from '../src/scan.js';
import { loadConfig } from '../src/config.js';

let replicaSet;
let app;

before(async () => {
  replicaSet = await MongoMemoryReplSet.create({ replSet: { count: 1, storageEngine: 'wiredTiger' } });
  await mongoose.connect(replicaSet.getUri('portal_test'));
  await Promise.all([ContainerImage.init(), VulnerabilityFinding.init(), SbomComponent.init()]);
  app = createApp({ CLIENT_ORIGIN: 'http://localhost:5173', SCAN_RATE_LIMIT: 100 }, pino({ level: 'silent' }));
}, { timeout: 120_000 });

beforeEach(async () => {
  await SbomComponent.deleteMany({});
  await VulnerabilityFinding.deleteMany({});
  await ContainerImage.deleteMany({});
});

after(async () => {
  await mongoose.disconnect();
  if (replicaSet) await replicaSet.stop();
});

const scan = (body = {}) => request(app).post('/api/scan/simulate').send(body);
const report = () => simulatedReport('ubi9', 'latest');

test('empty dashboard and ready health return explicit response shapes', async () => {
  const stats = await request(app).get('/api/dashboard/stats').expect(200);
  assert.deepEqual(stats.body, {
    totalImages: 0, criticalVulnerabilities: 0, openFindings: 0, complianceScore: 100,
  });
  const images = await request(app).get('/api/images').expect(200);
  assert.deepEqual(images.body, { images: [] });
  await request(app).get('/api/health').expect(200, { status: 'ok' });
});

test('default simulation persists findings, breakdowns, and dashboard counts', async () => {
  const result = await scan().expect(200);
  assert.equal(result.body.simulated, true);
  assert.equal(result.body.image.name, 'ubi9');
  assert.equal(result.body.openFindings, 3);
  assert.equal(result.body.image.securityStatus, 'Critical');
  const { body } = await request(app).get('/api/images').expect(200);
  assert.equal(body.images.length, 1);
  assert.deepEqual(body.images[0].vulnerabilityBreakdown, { Critical: 1, High: 1, Medium: 1, Low: 0 });
  assert.equal(body.images[0].findings.length, 3);
  assert.equal(body.images[0].findings[0].resolutionStatus, 'Open');
  assert.equal(body.images[0].findings[0].image, result.body.image._id);
  const stats = await request(app).get('/api/dashboard/stats').expect(200);
  assert.deepEqual(stats.body, {
    totalImages: 1, criticalVulnerabilities: 1, openFindings: 3, complianceScore: 0,
  });
});

test('rescan is idempotent, resolves absent findings, and reopens recurring findings', async () => {
  const original = await scan().expect(200);
  const firstFinding = await VulnerabilityFinding.findOne({ severity: 'Critical' }).lean();
  await scan().expect(200);
  assert.equal(await ContainerImage.countDocuments(), 1);
  assert.equal(await VulnerabilityFinding.countDocuments(), 3);

  const clean = await scan({ report: { Results: [] } }).expect(200);
  assert.equal(clean.body.simulated, false);
  assert.equal(clean.body.image.securityStatus, 'Safe');
  assert.equal(clean.body.image.uploadedAt, original.body.image.uploadedAt);
  assert.equal(await VulnerabilityFinding.countDocuments({ resolutionStatus: 'Fixed' }), 3);
  const fixed = await VulnerabilityFinding.findById(firstFinding._id);
  assert.ok(fixed.resolvedAt instanceof Date);
  const cleanImages = await request(app).get('/api/images').expect(200);
  assert.deepEqual(cleanImages.body.images[0].vulnerabilityBreakdown, { Critical: 0, High: 0, Medium: 0, Low: 0 });
  const cleanStats = await request(app).get('/api/dashboard/stats').expect(200);
  assert.deepEqual(cleanStats.body, {
    totalImages: 1, criticalVulnerabilities: 0, openFindings: 0, complianceScore: 100,
  });

  await scan().expect(200);
  const reopened = await VulnerabilityFinding.findById(firstFinding._id);
  assert.equal(reopened.resolutionStatus, 'Open');
  assert.equal(reopened.resolvedAt, null);
  assert.equal(reopened.firstDetectedAt.toISOString(), firstFinding.firstDetectedAt.toISOString());
});

test('partial resolution and distinct image tags produce correct compliance and critical counts', async () => {
  await scan().expect(200);
  const highOnly = report();
  highOnly.Results[0].Vulnerabilities = highOnly.Results[0].Vulnerabilities.filter((v) => v.Severity === 'HIGH');
  const result = await scan({ report: highOnly }).expect(200);
  assert.equal(result.body.image.securityStatus, 'Vulnerable');
  await scan({ imageName: 'ubi9', tag: 'clean', report: { Results: [{ Target: 'ubi9:clean', Vulnerabilities: null }] } }).expect(200);
  const stats = await request(app).get('/api/dashboard/stats').expect(200);
  assert.deepEqual(stats.body, {
    totalImages: 2, criticalVulnerabilities: 0, openFindings: 1, complianceScore: 50,
  });
});

test('duplicate findings deduplicate, but separate targets and versions remain distinct', async () => {
  const input = report();
  const vulnerability = input.Results[0].Vulnerabilities[0];
  input.Results[0].Vulnerabilities = [vulnerability, { ...vulnerability }, { ...vulnerability, InstalledVersion: '3.0.1' }];
  input.Results.push({ Target: 'second-layer', Vulnerabilities: [vulnerability] });
  const result = await scan({ report: input }).expect(200);
  assert.equal(result.body.openFindings, 3);
  assert.equal(await VulnerabilityFinding.countDocuments(), 3);
});

test('concurrent rescans preserve consistent image and finding state', async () => {
  await scan().expect(200);
  const responses = await Promise.all([
    scan({ report: { Results: [] } }),
    scan(),
    scan({ report: { Results: [] } }),
  ]);
  assert.ok(responses.every((response) => response.status === 200));
  assert.equal(await ContainerImage.countDocuments(), 1);
  assert.equal(await VulnerabilityFinding.countDocuments(), 3);
  const image = await ContainerImage.findOne();
  const open = await VulnerabilityFinding.countDocuments({ resolutionStatus: 'Open' });
  assert.equal(image.securityStatus, open ? 'Critical' : 'Safe');
  assert.ok(open === 0 || open === 3);
});

test('invalid and conflicting reports cannot alter existing scan state', async () => {
  await scan().expect(200);
  const invalidInputs = [
    { imageName: { $ne: '' } },
    { tag: 'bad tag' },
    { report: {} },
    { report: { Results: [{ Target: 'image', Vulnerabilities: [{ VulnerabilityID: 'bad' }] }] } },
    { unexpected: true },
  ];
  for (const body of invalidInputs) {
    const result = await scan(body).expect(422);
    assert.equal(result.body.error.code, 'VALIDATION_ERROR');
  }
  const conflict = report();
  conflict.Results[0].Vulnerabilities.push({ ...conflict.Results[0].Vulnerabilities[0], Severity: 'LOW' });
  const result = await scan({ report: conflict }).expect(422);
  assert.equal(result.body.error.code, 'CONFLICTING_FINDINGS');
  const unknownSeverity = report();
  unknownSeverity.Results[0].Vulnerabilities[0].Severity = 'UNKNOWN';
  await scan({ report: unknownSeverity }).expect(422);
  assert.equal(await VulnerabilityFinding.countDocuments({ resolutionStatus: 'Open' }), 3);
  assert.equal(await ContainerImage.countDocuments(), 1);
});

test('failed database write rolls back image status and resolution changes', async () => {
  await scan().expect(200);
  const collection = VulnerabilityFinding.collection.name;
  await mongoose.connection.db.command({
    collMod: collection,
    validator: { packageName: { $ne: 'reject-test-package' } },
    validationLevel: 'strict',
    validationAction: 'error',
  });
  try {
    const rejected = report();
    rejected.Results[0].Vulnerabilities = [{ ...rejected.Results[0].Vulnerabilities[1], PkgName: 'reject-test-package' }];
    const result = await scan({ report: rejected }).expect(500);
    assert.equal(result.body.error.code, 'INTERNAL_ERROR');
    assert.equal((await ContainerImage.findOne()).securityStatus, 'Critical');
    assert.equal(await VulnerabilityFinding.countDocuments({ resolutionStatus: 'Open' }), 3);
  } finally {
    await mongoose.connection.db.command({ collMod: collection, validator: {} });
  }
});

const sbomOf = (components) => ({ bomFormat: 'CycloneDX', specVersion: '1.5', components });
const sbomDetail = async (id) => (await request(app).get(`/api/images/${id}/sbom`).expect(200)).body;

test('simulated scan generates an SBOM whose vulnerable components match open findings', async () => {
  const result = await scan().expect(200);
  assert.equal(result.body.sbomComponents, 8);
  assert.ok(result.body.image.sbomGeneratedAt);

  const detail = await sbomDetail(result.body.image._id);
  assert.deepEqual(detail.summary, { total: 8, vulnerable: 3, withoutLicense: 1 });
  assert.equal(detail.image.name, 'ubi9');
  const openssl = detail.components.find((component) => component.name === 'openssl');
  assert.deepEqual(openssl.vulnerabilities, { Critical: 1, High: 0, Medium: 0, Low: 0 });
  assert.equal(openssl.openFindings, 1);
  assert.deepEqual(detail.components.find((component) => component.name === 'internal-agent').licenses, []);

  const summary = await request(app).get('/api/sbom/summary').expect(200);
  assert.deepEqual({ ...summary.body, topLicenses: undefined }, {
    totalComponents: 8, uniqueComponents: 8, imagesWithSbom: 1, vulnerableComponents: 3,
    componentsWithoutLicense: 1, licenseCount: 7, topLicenses: undefined,
  });
  assert.equal(summary.body.topLicenses.length, 5);
});

test('a report without an SBOM keeps existing components but clears fixed vulnerabilities', async () => {
  const first = await scan().expect(200);
  await scan({ report: { Results: [] } }).expect(200);
  const detail = await sbomDetail(first.body.image._id);
  assert.deepEqual(detail.summary, { total: 8, vulnerable: 0, withoutLicense: 1 });
});

test('a supplied CycloneDX SBOM replaces components, normalizes licenses and matches by name and version', async () => {
  const bom = sbomOf([
    { type: 'library', name: 'openssl', version: '3.0.0', purl: 'pkg:rpm/ubi/openssl@3.0.0', supplier: { name: 'OpenSSL' }, licenses: [{ license: { id: 'Apache-2.0' } }] },
    { type: 'library', name: 'openssl', version: '3.0.1', licenses: [{ expression: 'MIT OR Apache-2.0' }] },
    { type: 'library', name: 'vendored', licenses: [{ license: { name: 'Acme Commercial License' } }] },
    { type: 'library', name: 'vendored', licenses: [{ license: { name: 'Acme Commercial License' } }] },
  ]);
  const imported = await scan({ report: simulatedReport('ubi9', 'latest'), sbom: bom }).expect(200);
  assert.equal(imported.body.simulated, false);
  assert.equal(imported.body.sbomComponents, 3);
  let detail = await sbomDetail(imported.body.image._id);
  assert.deepEqual(detail.summary, { total: 3, vulnerable: 1, withoutLicense: 0 });
  const byVersion = Object.fromEntries(detail.components.filter((c) => c.name === 'openssl').map((c) => [c.version, c]));
  assert.equal(byVersion['3.0.0'].openFindings, 1);
  assert.equal(byVersion['3.0.1'].openFindings, 0);
  assert.equal(byVersion['3.0.0'].supplier, 'OpenSSL');
  assert.deepEqual(byVersion['3.0.1'].licenses, ['MIT OR Apache-2.0']);
  assert.equal(detail.components.find((component) => component.name === 'vendored').version, '');

  await scan({ report: { Results: [] }, sbom: sbomOf([{ type: 'application', name: 'only' }]) }).expect(200);
  detail = await sbomDetail(imported.body.image._id);
  assert.deepEqual(detail.components.map((component) => component.name), ['only']);
});

test('invalid or conflicting SBOMs are rejected without altering stored state', async () => {
  const first = await scan().expect(200);
  const component = { type: 'library', name: 'pkg', version: '1' };
  const invalid = [
    { sbom: { bomFormat: 'SPDX', specVersion: '1.5', components: [] } },
    { sbom: { bomFormat: 'CycloneDX', specVersion: 'x', components: [] } },
    { sbom: sbomOf([{ type: 'gadget', name: 'pkg' }]) },
    { sbom: sbomOf([{ type: 'library', name: '' }]) },
    { sbom: sbomOf([{ ...component, licenses: [{ license: {} }] }]) },
  ];
  for (const body of invalid) {
    const result = await scan(body).expect(422);
    assert.equal(result.body.error.code, 'VALIDATION_ERROR');
  }
  const conflict = await scan({ sbom: sbomOf([component, { ...component, type: 'application' }]) }).expect(422);
  assert.equal(conflict.body.error.code, 'CONFLICTING_COMPONENTS');
  assert.equal((await sbomDetail(first.body.image._id)).summary.total, 8);
});

test('CycloneDX export contains components and open vulnerabilities that reference them', async () => {
  const first = await scan().expect(200);
  const response = await request(app).get(`/api/images/${first.body.image._id}/sbom/export`).expect(200);
  assert.match(response.headers['content-disposition'], /attachment; filename="ubi9-latest\.cdx\.json"/);
  const bom = response.body;
  assert.equal(bom.bomFormat, 'CycloneDX');
  assert.equal(bom.specVersion, '1.5');
  assert.match(bom.serialNumber, /^urn:uuid:[0-9a-f-]{36}$/);
  assert.deepEqual(
    { name: bom.metadata.component.name, version: bom.metadata.component.version, type: bom.metadata.component.type },
    { name: 'ubi9', version: 'latest', type: 'container' },
  );
  assert.equal(bom.components.length, 8);
  const refs = new Set(bom.components.map((component) => component['bom-ref']));
  assert.equal(refs.size, 8);
  assert.equal(bom.vulnerabilities.length, 3);
  assert.ok(bom.vulnerabilities.every((vulnerability) => refs.has(vulnerability.affects[0].ref)));
  const critical = bom.vulnerabilities.find((vulnerability) => vulnerability.id === 'CVE-2024-1234');
  assert.deepEqual(critical.ratings, [{ severity: 'critical' }]);
  assert.equal(critical.recommendation, 'Upgrade to 3.0.14');
  const agent = bom.components.find((component) => component.name === 'internal-agent');
  assert.equal(agent.licenses, undefined);
  assert.deepEqual(bom.components.find((component) => component.name === 'glibc').licenses, [{ license: { id: 'LGPL-2.1-or-later' } }]);

  await scan({ report: { Results: [] } }).expect(200);
  const afterFix = await request(app).get(`/api/images/${first.body.image._id}/sbom/export`).expect(200);
  assert.deepEqual(afterFix.body.vulnerabilities, []);
});

test('SBOM endpoints report missing SBOMs, unknown images, and malformed ids explicitly', async () => {
  const noSbom = await scan({ report: { Results: [] } }).expect(200);
  const id = noSbom.body.image._id;
  const detail = await sbomDetail(id);
  assert.deepEqual(detail.components, []);
  assert.equal(detail.image.sbomGeneratedAt, null);
  const unavailable = await request(app).get(`/api/images/${id}/sbom/export`).expect(404);
  assert.equal(unavailable.body.error.code, 'SBOM_NOT_AVAILABLE');
  const unknown = await request(app).get('/api/images/aaaaaaaaaaaaaaaaaaaaaaaa/sbom').expect(404);
  assert.equal(unknown.body.error.code, 'IMAGE_NOT_FOUND');
  const malformed = await request(app).get('/api/images/not-an-id/sbom/export').expect(400);
  assert.equal(malformed.body.error.code, 'INVALID_IMAGE_ID');
  const empty = await request(app).get('/api/sbom/summary').expect(200);
  assert.equal(empty.body.totalComponents, 0);
});

test('a failed component write rolls back findings, image status, and the previous SBOM', async () => {
  const first = await scan().expect(200);
  const collection = SbomComponent.collection.name;
  await mongoose.connection.db.command({
    collMod: collection,
    validator: { name: { $ne: 'reject-sbom' } },
    validationLevel: 'strict',
    validationAction: 'error',
  });
  try {
    const result = await scan({
      report: { Results: [] }, sbom: sbomOf([{ type: 'library', name: 'reject-sbom', version: '1' }]),
    }).expect(500);
    assert.equal(result.body.error.code, 'INTERNAL_ERROR');
    assert.equal((await ContainerImage.findOne()).securityStatus, 'Critical');
    assert.equal(await VulnerabilityFinding.countDocuments({ resolutionStatus: 'Open' }), 3);
    assert.equal((await sbomDetail(first.body.image._id)).summary.total, 8);
  } finally {
    await mongoose.connection.db.command({ collMod: collection, validator: {} });
  }
});

test('malformed JSON, oversized requests, CORS, rate limiting, and missing routes are explicit', async () => {
  const invalidJson = await request(app).post('/api/scan/simulate')
    .set('Content-Type', 'application/json').send('{"report":').expect(400);
  assert.equal(invalidJson.body.error.code, 'INVALID_JSON');
  const oversized = await scan({ imageName: 'x'.repeat(1024 * 1024) }).expect(413);
  assert.equal(oversized.body.error.code, 'PAYLOAD_TOO_LARGE');
  const missing = await request(app).get('/api/missing').expect(404);
  assert.equal(missing.body.error.code, 'NOT_FOUND');
  const allowed = await request(app).get('/api/images').set('Origin', 'http://localhost:5173').expect(200);
  assert.equal(allowed.headers['access-control-allow-origin'], 'http://localhost:5173');
  const denied = await request(app).get('/api/images').set('Origin', 'https://untrusted.example').expect(200);
  assert.notEqual(denied.headers['access-control-allow-origin'], 'https://untrusted.example');

  const limited = createApp({ CLIENT_ORIGIN: 'http://localhost:5173', SCAN_RATE_LIMIT: 1 }, pino({ level: 'silent' }));
  await request(limited).post('/api/scan/simulate').send({}).expect(200);
  const throttled = await request(limited).post('/api/scan/simulate').send({}).expect(429);
  assert.equal(throttled.body.error.code, 'RATE_LIMITED');
  assert.ok(throttled.headers['retry-after']);
});

test('configuration fails explicitly for missing database URI or invalid settings', () => {
  assert.throws(() => loadConfig({}), /MONGODB_URI/);
  assert.throws(() => loadConfig({ MONGODB_URI: 'not-a-uri', PORT: 'oops' }), /Invalid server configuration/);
  const config = loadConfig({ MONGODB_URI: 'mongodb://localhost:27017/test', PORT: '5001' });
  assert.equal(config.PORT, 5001);
  assert.equal(config.CLIENT_ORIGIN, 'http://localhost:5173');
});

test('server entry point starts against a replica set and serves health and scan APIs', async () => {
  const reservation = createServer();
  reservation.listen(0, '127.0.0.1');
  await once(reservation, 'listening');
  const port = reservation.address().port;
  await new Promise((resolve, reject) => reservation.close((error) => error ? reject(error) : resolve()));

  const child = spawn(process.execPath, ['src/index.js'], {
    cwd: new URL('..', import.meta.url),
    env: {
      ...process.env,
      NODE_ENV: 'test',
      PORT: String(port),
      MONGODB_URI: replicaSet.getUri('startup_test'),
      LOG_LEVEL: 'info',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let logs = '';
  child.stdout.on('data', (data) => { logs += data; });
  child.stderr.on('data', (data) => { logs += data; });
  const exited = once(child, 'exit');
  try {
    const deadline = Date.now() + 15_000;
    while (!logs.includes('Container Security API listening')) {
      assert.equal(child.exitCode, null, `Server exited before readiness: ${logs}`);
      assert.ok(Date.now() < deadline, `Server startup timed out: ${logs}`);
      await delay(50);
    }
    const baseUrl = `http://127.0.0.1:${port}`;
    const health = await fetch(`${baseUrl}/api/health`);
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { status: 'ok' });
    const scanResponse = await fetch(`${baseUrl}/api/scan/simulate`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}',
    });
    assert.equal(scanResponse.status, 200);
    assert.equal((await scanResponse.json()).openFindings, 3);
    const stats = await fetch(`${baseUrl}/api/dashboard/stats`);
    assert.deepEqual(await stats.json(), {
      totalImages: 1, criticalVulnerabilities: 1, openFindings: 3, complianceScore: 0,
    });
  } finally {
    if (child.exitCode === null) child.kill();
    await exited;
  }
}, { timeout: 30_000 });

test('disconnected database reports unavailable rather than buffering API requests', async () => {
  await mongoose.disconnect();
  try {
    await request(app).get('/api/health').expect(503, { status: 'unavailable' });
    const result = await request(app).get('/api/images').expect(503);
    assert.equal(result.body.error.code, 'DATABASE_UNAVAILABLE');
    await request(app).post('/api/scan/simulate').send({}).expect(503);
  } finally {
    await mongoose.connect(replicaSet.getUri('portal_test'));
  }
});
