import { test } from 'node:test';
import assert from 'node:assert/strict';
import { filterImages, filterFindings, severityTotals } from '../src/inventory.js';

const images = [
  {
    name: 'team/alpine', tag: '3.20', securityStatus: 'Critical',
    vulnerabilityBreakdown: { Critical: 1, High: 0, Medium: 0, Low: 0 },
    findings: [
      { _id: '1', cveId: 'CVE-2024-1234', packageName: 'openssl', severity: 'Critical', resolutionStatus: 'Open' },
      { _id: '2', cveId: 'CVE-2024-5678', packageName: 'curl', severity: 'High', resolutionStatus: 'Fixed' },
    ],
  },
  {
    name: 'team/alpine', tag: 'clean', securityStatus: 'Safe',
    vulnerabilityBreakdown: { Critical: 0, High: 0, Medium: 0, Low: 0 },
    findings: [],
  },
];

test('image filtering combines case-insensitive image/tag search and status', () => {
  assert.equal(filterImages(images, ' ALPINE:3.20 ', 'All').length, 1);
  assert.equal(filterImages(images, 'alpine', 'Safe')[0].tag, 'clean');
  assert.equal(filterImages(images, 'missing', 'All').length, 0);
});

test('findings search matches CVE, package, or image while respecting severity and resolution', () => {
  assert.deepEqual(filterFindings(images, 'OPENSSL', 'Critical', 'Open').map((finding) => finding._id), ['1']);
  assert.equal(filterFindings(images, 'CVE-2024-5678', 'All', 'Open').length, 0);
  assert.equal(filterFindings(images, 'alpine:3.20', 'High', 'Fixed')[0].imageTag, '3.20');
  assert.deepEqual(filterFindings(images, '', 'All', 'All').map((finding) => finding.severity), ['Critical', 'High']);
});

test('severity totals use active breakdowns rather than counting fixed history', () => {
  assert.deepEqual(severityTotals(images), { Critical: 1, High: 0, Medium: 0, Low: 0 });
  assert.deepEqual(severityTotals([]), { Critical: 0, High: 0, Medium: 0, Low: 0 });
});
