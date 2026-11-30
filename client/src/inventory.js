export const SEVERITIES = ['Critical', 'High', 'Medium', 'Low'];

export function filterImages(images, search, status) {
  const query = search.trim().toLowerCase();
  return images.filter((image) =>
    `${image.name}:${image.tag}`.toLowerCase().includes(query)
    && (status === 'All' || image.securityStatus === status));
}

export function filterFindings(images, search, severity, resolution) {
  const query = search.trim().toLowerCase();
  return images.flatMap((image) => image.findings.map((finding) => ({
    ...finding, imageName: image.name, imageTag: image.tag,
  }))).filter((finding) =>
    [finding.cveId, finding.packageName, `${finding.imageName}:${finding.imageTag}`]
      .some((value) => value.toLowerCase().includes(query))
    && (severity === 'All' || finding.severity === severity)
    && (resolution === 'All' || finding.resolutionStatus === resolution))
    .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)
      || a.cveId.localeCompare(b.cveId));
}

export function severityTotals(images) {
  return Object.fromEntries(SEVERITIES.map((severity) => [
    severity, images.reduce((sum, image) => sum + image.vulnerabilityBreakdown[severity], 0),
  ]));
}
