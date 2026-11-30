import { test } from 'node:test';
import assert from 'node:assert/strict';
import { filterImages, filterFindings, filterComponents, severityTotals } from '../src/inventory.js';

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

test('component filtering searches names, versions, and licenses and sorts vulnerable first', () => {
  const component = (name, version, licenses, openFindings) => ({
    name, version, purl: '', supplier: '', licenses, openFindings,
  });
  const components = [
    component('zlib', '1.2.11', ['Zlib'], 0),
    component('openssl', '3.0.0', ['Apache-2.0'], 2),
    component('agent', '1.0', [], 0),
  ];
  assert.deepEqual(filterComponents(components, '', 'All').map((c) => c.name), ['openssl', 'agent', 'zlib']);
  assert.deepEqual(filterComponents(components, 'APACHE', 'All').map((c) => c.name), ['openssl']);
  assert.deepEqual(filterComponents(components, '1.2', 'All').map((c) => c.name), ['zlib']);
  assert.deepEqual(filterComponents(components, '', 'Vulnerable').map((c) => c.name), ['openssl']);
  assert.deepEqual(filterComponents(components, '', 'No license').map((c) => c.name), ['agent']);
});

test('severity totals use active breakdowns rather than counting fixed history', () => {
  assert.deepEqual(severityTotals(images), { Critical: 1, High: 0, Medium: 0, Low: 0 });
  assert.deepEqual(severityTotals([]), { Critical: 0, High: 0, Medium: 0, Low: 0 });
});
