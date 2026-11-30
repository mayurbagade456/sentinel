import { z } from 'zod';

const severity = z.enum(['Critical', 'High', 'Medium', 'Low']);
const finding = z.object({
  _id: z.string(),
  cveId: z.string(),
  severity,
  packageName: z.string(),
  installedVersion: z.string(),
  fixedVersion: z.string(),
  target: z.string(),
  description: z.string(),
  resolutionStatus: z.enum(['Open', 'Fixed']),
});
const image = z.object({
  _id: z.string(),
  name: z.string(),
  tag: z.string(),
  lastScannedAt: z.iso.datetime(),
  securityStatus: z.enum(['Safe', 'Vulnerable', 'Critical']),
  sbomGeneratedAt: z.iso.datetime().nullable().optional(),
  openFindings: z.number().int().nonnegative(),
  vulnerabilityBreakdown: z.object({
    Critical: z.number().int().nonnegative(),
    High: z.number().int().nonnegative(),
    Medium: z.number().int().nonnegative(),
    Low: z.number().int().nonnegative(),
  }),
  findings: z.array(finding),
});
const statsSchema = z.object({
  totalImages: z.number().int().nonnegative(),
  criticalVulnerabilities: z.number().int().nonnegative(),
  openFindings: z.number().int().nonnegative(),
  complianceScore: z.number().min(0).max(100),
});
const baseUrl = (import.meta.env.VITE_API_URL || '').replace(/\/+$/, '');

async function request(path, options = {}) {
  const response = await fetch(`${baseUrl}/api${path}`, options);
  let body;
  try {
    body = await response.json();
  } catch {
    throw new Error(`API returned an unreadable response (HTTP ${response.status}). Check the backend and proxy.`);
  }
  if (!response.ok) {
    const detail = body.error?.details?.map((item) => `${item.path}: ${item.message}`).join('; ');
    throw new Error(`${body.error?.message || `Request failed (HTTP ${response.status}).`}${detail ? ` ${detail}` : ''}`);
  }
  return body;
}

function validate(schema, body) {
  const result = schema.safeParse(body);
  if (!result.success) throw new Error('The API returned an unexpected data format. Check frontend/backend versions.');
  return result.data;
}

export async function loadDashboard(signal) {
  const [stats, inventory] = await Promise.all([
    request('/dashboard/stats', { signal }),
    request('/images', { signal }),
  ]);
  return {
    stats: validate(statsSchema, stats),
    images: validate(z.object({ images: z.array(image) }), inventory).images,
  };
}

export async function runScan(imageName, tag) {
  const body = await request('/scan/simulate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ imageName, tag }),
  });
  return validate(z.object({ openFindings: z.number().int().nonnegative(), simulated: z.boolean() }), body);
}

const count = z.number().int().nonnegative();
const sbomComponent = z.object({
  _id: z.string(),
  name: z.string(),
  version: z.string(),
  type: z.string(),
  purl: z.string(),
  supplier: z.string(),
  licenses: z.array(z.string()),
  vulnerabilities: z.object({ Critical: count, High: count, Medium: count, Low: count }),
  openFindings: count,
});
const sbomDetail = z.object({
  image: z.object({
    _id: z.string(), name: z.string(), tag: z.string(), sbomGeneratedAt: z.iso.datetime().nullable(),
  }),
  components: z.array(sbomComponent),
  summary: z.object({ total: count, vulnerable: count, withoutLicense: count }),
});
const sbomSummary = z.object({
  totalComponents: count,
  uniqueComponents: count,
  imagesWithSbom: count,
  vulnerableComponents: count,
  componentsWithoutLicense: count,
  licenseCount: count,
  topLicenses: z.array(z.object({ license: z.string(), count })),
});

export async function loadSbom(imageId, signal) {
  const [summary, detail] = await Promise.all([
    request('/sbom/summary', { signal }),
    imageId ? request(`/images/${encodeURIComponent(imageId)}/sbom`, { signal }) : null,
  ]);
  return {
    summary: validate(sbomSummary, summary),
    detail: detail ? validate(sbomDetail, detail) : null,
  };
}

export function exportSbom(imageId) {
  return request(`/images/${encodeURIComponent(imageId)}/sbom/export`);
}
