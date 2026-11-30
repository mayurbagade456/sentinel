import { ContainerImage } from './models/ContainerImage.js';
import { VulnerabilityFinding, SEVERITIES } from './models/VulnerabilityFinding.js';

const findingsLookup = {
  $lookup: {
    from: VulnerabilityFinding.collection.name,
    localField: '_id',
    foreignField: 'image',
    as: 'findings',
  },
};

export async function listImages() {
  const images = await ContainerImage.aggregate([
    { $sort: { lastScannedAt: -1, _id: 1 } },
    findingsLookup,
    { $project: { createdAt: 0, updatedAt: 0 } },
  ]);
  return images.map((image) => {
    const open = image.findings.filter((finding) => finding.resolutionStatus === 'Open');
    return {
      ...image,
      vulnerabilityBreakdown: Object.fromEntries(SEVERITIES.map((severity) => [
        severity, open.filter((finding) => finding.severity === severity).length,
      ])),
      openFindings: open.length,
      findings: image.findings.sort((a, b) =>
        SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)
        || a.cveId.localeCompare(b.cveId)),
    };
  });
}

export async function dashboardStats() {
  const [stats] = await ContainerImage.aggregate([
    {
      $lookup: {
        from: VulnerabilityFinding.collection.name,
        let: { imageId: '$_id' },
        pipeline: [
          { $match: { $expr: { $eq: ['$image', '$$imageId'] }, resolutionStatus: 'Open' } },
          { $group: {
            _id: null,
            open: { $sum: 1 },
            critical: { $sum: { $cond: [{ $eq: ['$severity', 'Critical'] }, 1, 0] } },
          } },
        ],
        as: 'counts',
      },
    },
    { $group: {
      _id: null,
      totalImages: { $sum: 1 },
      safeImages: { $sum: { $cond: [{ $eq: ['$securityStatus', 'Safe'] }, 1, 0] } },
      openFindings: { $sum: { $ifNull: [{ $arrayElemAt: ['$counts.open', 0] }, 0] } },
      criticalVulnerabilities: { $sum: { $ifNull: [{ $arrayElemAt: ['$counts.critical', 0] }, 0] } },
    } },
  ]);
  const { totalImages = 0, safeImages = 0, openFindings = 0, criticalVulnerabilities = 0 } = stats ?? {};
  return {
    totalImages,
    criticalVulnerabilities,
    openFindings,
    complianceScore: totalImages ? Math.round(safeImages / totalImages * 100) : 100,
  };
}
