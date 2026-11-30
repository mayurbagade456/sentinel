import mongoose from 'mongoose';
import { z } from 'zod';
import { ContainerImage } from './models/ContainerImage.js';
import { VulnerabilityFinding } from './models/VulnerabilityFinding.js';
import { SbomComponent } from './models/SbomComponent.js';
import { cycloneDxSchema, normalizeSbom, simulatedSbom } from './sbom.js';
import { HttpError } from './errors.js';

const text = (max) => z.string().trim().min(1).max(max);
const vulnerabilitySchema = z.object({
  VulnerabilityID: z.string().regex(/^CVE-\d{4}-\d{4,}$/),
  Severity: z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']),
  PkgName: text(255),
  InstalledVersion: text(255),
  FixedVersion: z.string().max(255).default(''),
  Description: text(10000).optional(),
  Title: text(10000).optional(),
}).refine((value) => value.Description || value.Title, {
  message: 'Each vulnerability requires Description or Title.',
});

const scanSchema = z.object({
  imageName: z.string().trim().min(1).max(255)
    .regex(/^[a-z0-9][a-z0-9._/-]*(?::[0-9]+\/[a-z0-9._/-]+)?$/).default('ubi9'),
  tag: z.string().regex(/^[\w][\w.-]{0,127}$/).default('latest'),
  report: z.object({
    Results: z.array(z.object({
      Target: text(1024),
      Vulnerabilities: z.array(vulnerabilitySchema).max(2000).nullable().optional(),
    })).max(100),
  }).optional(),
  sbom: cycloneDxSchema.optional(),
}).strict();

export function parseScanRequest(body) {
  const parsed = scanSchema.safeParse(body);
  if (!parsed.success) {
    throw new HttpError(422, 'VALIDATION_ERROR', 'Invalid scan request.', parsed.error.issues.map(
      ({ path, message }) => ({ path: path.join('.'), message }),
    ));
  }
  return parsed.data;
}

export function simulatedReport(imageName, tag) {
  return {
    Results: [{
      Target: `${imageName}:${tag}`,
      Vulnerabilities: [
        {
          VulnerabilityID: 'CVE-2024-1234', Severity: 'CRITICAL', PkgName: 'openssl',
          InstalledVersion: '3.0.0', FixedVersion: '3.0.14',
          Description: 'Synthetic demo finding: a vulnerable cryptographic library.',
        },
        {
          VulnerabilityID: 'CVE-2024-5678', Severity: 'HIGH', PkgName: 'curl',
          InstalledVersion: '8.0.0', FixedVersion: '8.8.0',
          Description: 'Synthetic demo finding: an outdated HTTP client library.',
        },
        {
          VulnerabilityID: 'CVE-2024-9012', Severity: 'MEDIUM', PkgName: 'zlib',
          InstalledVersion: '1.2.11', FixedVersion: '1.3.1',
          Description: 'Synthetic demo finding: an outdated compression library.',
        },
      ],
    }],
  };
}

function normalizeReport(report) {
  const findings = new Map();
  for (const result of report.Results) {
    for (const entry of result.Vulnerabilities ?? []) {
      const finding = {
        cveId: entry.VulnerabilityID,
        severity: entry.Severity[0] + entry.Severity.slice(1).toLowerCase(),
        packageName: entry.PkgName,
        installedVersion: entry.InstalledVersion,
        fixedVersion: entry.FixedVersion,
        target: result.Target,
        description: entry.Description || entry.Title,
      };
      const key = JSON.stringify([
        finding.cveId, finding.packageName, finding.installedVersion, finding.target,
      ]);
      const previous = findings.get(key);
      if (previous && JSON.stringify(previous) !== JSON.stringify(finding)) {
        throw new HttpError(422, 'CONFLICTING_FINDINGS', 'Report contains conflicting duplicate findings.');
      }
      findings.set(key, finding);
    }
  }
  return [...findings.values()];
}

export async function ingestScan(input) {
  const simulated = !input.report;
  const report = input.report ?? simulatedReport(input.imageName, input.tag);
  const findings = normalizeReport(report);
  // A supplied SBOM replaces the image's components; a simulated scan generates one;
  // a report without an SBOM leaves the existing components untouched.
  const components = input.sbom ? normalizeSbom(input.sbom) : simulated ? simulatedSbom() : null;
  const securityStatus = findings.some((finding) => finding.severity === 'Critical')
    ? 'Critical' : findings.length ? 'Vulnerable' : 'Safe';
  const scannedAt = new Date();

  const image = await mongoose.connection.transaction(async (session) => {
    const savedImage = await ContainerImage.findOneAndUpdate(
      { name: input.imageName, tag: input.tag },
      {
        $set: { securityStatus, lastScannedAt: scannedAt, ...(components && { sbomGeneratedAt: scannedAt }) },
        $setOnInsert: { uploadedAt: scannedAt },
      },
      { upsert: true, new: true, runValidators: true, session },
    );

    // The report is a complete snapshot: absent findings are resolved, present ones reopen.
    await VulnerabilityFinding.updateMany(
      { image: savedImage._id, resolutionStatus: 'Open' },
      { $set: { resolutionStatus: 'Fixed', resolvedAt: scannedAt } },
      { session },
    );
    if (findings.length) {
      await VulnerabilityFinding.bulkWrite(findings.map((finding) => ({
        updateOne: {
          filter: {
            image: savedImage._id,
            cveId: finding.cveId,
            packageName: finding.packageName,
            installedVersion: finding.installedVersion,
            target: finding.target,
          },
          update: {
            $set: { ...finding, resolutionStatus: 'Open', lastDetectedAt: scannedAt, resolvedAt: null },
            $setOnInsert: { image: savedImage._id, firstDetectedAt: scannedAt },
          },
          upsert: true,
        },
      })), { session });
    }
    if (components) {
      await SbomComponent.deleteMany({ image: savedImage._id }, { session });
      if (components.length) {
        await SbomComponent.insertMany(
          components.map((component) => ({ ...component, image: savedImage._id })),
          { session },
        );
      }
    }
    return savedImage;
  });

  return {
    image: image.toObject(),
    scannedAt,
    simulated,
    openFindings: findings.length,
    sbomComponents: components ? components.length : null,
  };
}
