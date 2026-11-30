import { randomUUID } from 'node:crypto';
import mongoose from 'mongoose';
import { z } from 'zod';
import { ContainerImage } from './models/ContainerImage.js';
import { VulnerabilityFinding, SEVERITIES } from './models/VulnerabilityFinding.js';
import { SbomComponent, COMPONENT_TYPES } from './models/SbomComponent.js';
import { HttpError } from './errors.js';

const text = (max) => z.string().trim().min(1).max(max);

const licenseEntry = z.union([
  z.object({
    license: z.object({ id: text(255).optional(), name: text(255).optional() })
      .refine((value) => value.id || value.name, { message: 'A license needs an id or a name.' }),
  }),
  z.object({ expression: text(255) }),
]);

const cycloneDxComponent = z.object({
  type: z.enum(COMPONENT_TYPES),
  name: text(255),
  version: z.string().trim().max(255).optional(),
  purl: z.string().trim().max(1024).optional(),
  supplier: z.object({ name: z.string().trim().max(255).optional() }).optional(),
  licenses: z.array(licenseEntry).max(20).optional(),
});

export const cycloneDxSchema = z.object({
  bomFormat: z.literal('CycloneDX'),
  specVersion: z.string().regex(/^1\.\d+$/),
  components: z.array(cycloneDxComponent).max(5000),
});

function licenseValues(entries = []) {
  const values = entries.map((entry) => entry.expression ?? entry.license.id ?? entry.license.name);
  return [...new Set(values)];
}

// Normalizes a CycloneDX document into component records. Exact duplicates collapse;
// the same component identity with different details is rejected as ambiguous.
export function normalizeSbom(document) {
  const components = new Map();
  for (const entry of document.components) {
    const component = {
      name: entry.name,
      version: entry.version ?? '',
      type: entry.type,
      purl: entry.purl ?? '',
      supplier: entry.supplier?.name ?? '',
      licenses: licenseValues(entry.licenses),
    };
    const key = JSON.stringify([component.name, component.version, component.purl]);
    const previous = components.get(key);
    if (previous && JSON.stringify(previous) !== JSON.stringify(component)) {
      throw new HttpError(422, 'CONFLICTING_COMPONENTS', 'SBOM contains conflicting duplicate components.');
    }
    components.set(key, component);
  }
  return [...components.values()];
}

// The first three components match the synthetic findings produced by simulatedReport.
export function simulatedSbom() {
  const library = (name, version, licenses, supplier) => ({
    name, version, type: 'library', purl: `pkg:generic/${name}@${version}`, supplier, licenses,
  });
  return [
    library('openssl', '3.0.0', ['Apache-2.0'], 'OpenSSL Project'),
    library('curl', '8.0.0', ['curl'], 'curl project'),
    library('zlib', '1.2.11', ['Zlib'], 'zlib project'),
    library('glibc', '2.34', ['LGPL-2.1-or-later'], 'GNU Project'),
    library('libxml2', '2.9.14', ['MIT'], 'GNOME Project'),
    library('bash', '5.1.16', ['GPL-3.0-or-later'], 'GNU Project'),
    library('ca-certificates', '2023.2.60', ['MPL-2.0'], 'Mozilla'),
    {
      name: 'internal-agent', version: '1.4.2', type: 'application',
      purl: '', supplier: '', licenses: [],
    },
  ];
}

const keyOf = (name, version) => JSON.stringify([name, version]);

async function openFindingCounts(imageIds) {
  const findings = await VulnerabilityFinding.find(
    { image: { $in: imageIds }, resolutionStatus: 'Open' },
    { image: 1, packageName: 1, installedVersion: 1, severity: 1 },
  ).lean();
  const counts = new Map();
  for (const finding of findings) {
    const key = `${finding.image}${keyOf(finding.packageName, finding.installedVersion)}`;
    const entry = counts.get(key) ?? Object.fromEntries(SEVERITIES.map((severity) => [severity, 0]));
    entry[finding.severity] += 1;
    counts.set(key, entry);
  }
  return counts;
}

function vulnerabilitiesFor(counts, component) {
  const found = counts.get(`${component.image}${keyOf(component.name, component.version)}`);
  const breakdown = found ?? Object.fromEntries(SEVERITIES.map((severity) => [severity, 0]));
  return { breakdown, open: Object.values(breakdown).reduce((sum, count) => sum + count, 0) };
}

function parseImageId(id) {
  if (!/^[a-f\d]{24}$/i.test(id)) {
    throw new HttpError(400, 'INVALID_IMAGE_ID', 'The image id is not valid.');
  }
  return new mongoose.Types.ObjectId(id);
}

async function findImage(id) {
  const image = await ContainerImage.findById(parseImageId(id)).lean();
  if (!image) throw new HttpError(404, 'IMAGE_NOT_FOUND', 'Image not found.');
  return image;
}

export async function imageSbom(id) {
  const image = await findImage(id);
  const components = await SbomComponent.find({ image: image._id }).sort({ name: 1, version: 1 }).lean();
  const counts = await openFindingCounts([image._id]);
  const rows = components.map((component) => {
    const { breakdown, open } = vulnerabilitiesFor(counts, component);
    return {
      _id: component._id,
      name: component.name,
      version: component.version,
      type: component.type,
      purl: component.purl,
      supplier: component.supplier,
      licenses: component.licenses,
      vulnerabilities: breakdown,
      openFindings: open,
    };
  });
  return {
    image: {
      _id: image._id, name: image.name, tag: image.tag, sbomGeneratedAt: image.sbomGeneratedAt ?? null,
    },
    components: rows,
    summary: {
      total: rows.length,
      vulnerable: rows.filter((row) => row.openFindings > 0).length,
      withoutLicense: rows.filter((row) => !row.licenses.length).length,
    },
  };
}

export async function sbomSummary() {
  const [components, imagesWithSbom] = await Promise.all([
    SbomComponent.find({}, { image: 1, name: 1, version: 1, licenses: 1 }).lean(),
    ContainerImage.countDocuments({ sbomGeneratedAt: { $ne: null } }),
  ]);
  const counts = await openFindingCounts([...new Set(components.map((component) => component.image))]);
  const licenseCounts = new Map();
  for (const component of components) {
    for (const license of component.licenses) {
      licenseCounts.set(license, (licenseCounts.get(license) ?? 0) + 1);
    }
  }
  return {
    totalComponents: components.length,
    uniqueComponents: new Set(components.map((component) => keyOf(component.name, component.version))).size,
    imagesWithSbom,
    vulnerableComponents: components.filter((component) => vulnerabilitiesFor(counts, component).open > 0).length,
    componentsWithoutLicense: components.filter((component) => !component.licenses.length).length,
    licenseCount: licenseCounts.size,
    topLicenses: [...licenseCounts.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 5)
      .map(([license, count]) => ({ license, count })),
  };
}

function cycloneDxLicense(value) {
  if (/\s(AND|OR|WITH)\s/.test(value)) return { expression: value };
  if (/^[A-Za-z0-9][A-Za-z0-9.+-]*$/.test(value)) return { license: { id: value } };
  return { license: { name: value } };
}

export async function exportCycloneDx(id) {
  const image = await findImage(id);
  if (!image.sbomGeneratedAt) {
    throw new HttpError(404, 'SBOM_NOT_AVAILABLE', 'This image has no SBOM yet. Run a scan first.');
  }
  const components = await SbomComponent.find({ image: image._id }).sort({ name: 1, version: 1 }).lean();
  const findings = await VulnerabilityFinding.find({ image: image._id, resolutionStatus: 'Open' }).lean();
  const refs = new Map();
  const bomComponents = components.map((component) => {
    const ref = component.purl || `${component.name}@${component.version || 'unknown'}`;
    refs.set(keyOf(component.name, component.version), ref);
    return {
      'bom-ref': ref,
      type: component.type,
      name: component.name,
      ...(component.version && { version: component.version }),
      ...(component.purl && { purl: component.purl }),
      ...(component.supplier && { supplier: { name: component.supplier } }),
      ...(component.licenses.length && { licenses: component.licenses.map(cycloneDxLicense) }),
    };
  });
  const vulnerabilities = findings.flatMap((finding) => {
    const ref = refs.get(keyOf(finding.packageName, finding.installedVersion));
    if (!ref) return [];
    return [{
      id: finding.cveId,
      ratings: [{ severity: finding.severity.toLowerCase() }],
      description: finding.description,
      ...(finding.fixedVersion && { recommendation: `Upgrade to ${finding.fixedVersion}` }),
      affects: [{ ref }],
    }];
  });
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: image.sbomGeneratedAt.toISOString(),
      tools: { components: [{ type: 'application', name: 'sentinel', version: '1.0.0' }] },
      component: { type: 'container', 'bom-ref': `${image.name}:${image.tag}`, name: image.name, version: image.tag },
    },
    components: bomComponents,
    vulnerabilities,
  };
}
