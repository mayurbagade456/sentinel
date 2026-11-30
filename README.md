# Container Security & Vulnerability Management Portal

<p align="center">
  <img src="docs/assets/banner.png" alt="Sentinel container security dashboard showing the overview and findings pages" width="100%" />
</p>

A MERN portfolio project with an Express/Mongoose backend and a responsive React/Tailwind dashboard.
The dashboard includes dark/light themes, image inventory, searchable vulnerability findings,
severity/status filters, summary cards, and an interactive simulated scan workflow.
No actual container scan is performed. Default CVEs, packages, and remediation versions are synthetic demo data, not security advisories.

## Structure

```text
.
|-- package.json
|-- package-lock.json
|-- docs/
|   |-- assets/          # banner.png and the screenshots it uses
|   `-- banner/
|       `-- banner.html  # editable banner source
|-- server/
|   |-- .env.example
|   |-- package.json
|   |-- src/
|   |   |-- index.js
|   |   |-- app.js
|   |   |-- config.js
|   |   |-- errors.js
|   |   |-- dashboard.js
|   |   |-- scan.js
|   |   |-- sbom.js
|   |   `-- models/
|   |       |-- ContainerImage.js
|   |       |-- SbomComponent.js
|   |       `-- VulnerabilityFinding.js
|   `-- test/
|       `-- api.test.js
`-- client/
    |-- .env.example
    |-- package.json
    |-- index.html
    |-- vite.config.js
    |-- src/
    |   |-- main.jsx
    |   |-- App.jsx
    |   |-- Sbom.jsx
    |   |-- api.js
    |   |-- inventory.js
    |   `-- styles.css
    `-- test/
        `-- inventory.test.js
```

## Prerequisites

- Node.js 22.12+ and npm.
- MongoDB 7+ with transactions: a replica set, sharded cluster, or MongoDB Atlas.
- For local Docker instructions, Docker Desktop must be running in Linux container mode.

## Setup (PowerShell)

### 1. Install packages

Run from the project root:

```powershell
npm install
Copy-Item .\server\.env.example .\server\.env
```

Commit the generated lockfile. Subsequent installations can use `npm ci`.
Never commit `.env` or database credentials.

### 2. Start a local MongoDB replica set

A standalone MongoDB cannot provide atomic multi-collection updates.
This dedicated development container binds only to localhost and keeps data in a named volume:

```powershell
docker run --name container-security-mongo -d -p 127.0.0.1:27017:27017 -v container-security-mongo-data:/data/db mongo:8.0 --replSet rs0 --bind_ip_all
docker exec container-security-mongo mongosh --quiet --eval 'db.adminCommand({ ping: 1 })'
docker exec container-security-mongo mongosh --quiet --eval 'rs.initiate({_id: "rs0", members: [{_id: 0, host: "localhost:27017"}]})'
docker exec container-security-mongo mongosh --quiet --eval 'db.hello().isWritablePrimary'
```

Wait until the final command returns `true` before starting the API. If MongoDB already occupies port 27017,
use an unused host port and change the URI accordingly with `directConnection=true`; do not stop an unrelated database.
After restarting your machine, use `docker start container-security-mongo`; do not initialize the replica set again.

Alternatively, set `MONGODB_URI` in `server/.env` to an Atlas connection string.
Configure Atlas network access and a dedicated database user with only the needed database permissions.
The API initializes its unique indexes before accepting requests.

### 3. Configure the API

| Variable | Default/example | Purpose |
|---|---|---|
| `NODE_ENV` | `development` | Runtime environment |
| `PORT` | `5000` | API port |
| `HOST` | `127.0.0.1` | IPv4 bind address; loopback by default |
| `MONGODB_URI` | See `server/.env.example` | Required MongoDB connection |
| `CLIENT_ORIGIN` | `http://localhost:5173` | Allowed browser origin |
| `LOG_LEVEL` | `info` | Structured JSON logging level |
| `SCAN_RATE_LIMIT` | `20` | Scan requests per client IP per minute |

### 4. Start and verify

```powershell
npm run dev:server
```

In a second terminal:

```powershell
Invoke-RestMethod http://localhost:5000/api/health
Invoke-RestMethod -Method Post -Uri http://localhost:5000/api/scan/simulate -ContentType 'application/json' -Body '{}'
Invoke-RestMethod http://localhost:5000/api/dashboard/stats
Invoke-RestMethod http://localhost:5000/api/images
```

For a non-watch process, use `npm run start:server`. Run it from the project root through the workspace script
so dotenv loads `server/.env`. Startup fails explicitly when configuration, database connectivity, indexes, or transaction support are invalid.

### 5. Start the dashboard

Keep the backend running. In a second terminal at the project root:

```powershell
npm run dev:client
```

Open **http://127.0.0.1:5173**. Vite proxies `/api` requests to the backend on port 5000,
so no frontend `.env` is required locally. Both servers bind to loopback by default.
Use "Run New Scan", enter an image name and tag, and submit; the inventory and summary reload
after the scan is saved. Existing image/tag pairs are rescanned without creating duplicates.

The navigation switches between overview, image inventory, findings, SBOM, and Help. Search and filters work against
the loaded inventory; the findings view defaults to Open and can show Fixed history.
The SBOM tab shows an image's components with licenses and open findings, filters by vulnerable or
unlicensed components, and exports the image's bill of materials as CycloneDX JSON.
The sun/moon button switches between pastel light and dark themes for the current session.
API errors appear explicitly, and failed refreshes retain the previous data with a warning.
The Refresh button reloads external changes; this MVP does not poll or use WebSockets.

For an optimized frontend build:

```powershell
npm run build:client
npm run preview:client
```

Preview runs locally on port 5173; stop the dev frontend before starting preview.
For deployment, serve `client/dist` with a same-origin `/api` reverse proxy, or set
`VITE_API_URL` in `client/.env` to the separate API origin **before building**.
Vite environment variables are public, not a place for secrets.
For a separate API origin, configure the backend `CLIENT_ORIGIN` to the actual frontend origin.

## Database design

### ContainerImage

`name`, `tag`, `uploadedAt` (first ingestion), `lastScannedAt`, `securityStatus`, and timestamps.
`name + tag` is unique. Every scan updates `lastScannedAt`, never the original upload date.

- **Critical:** at least one open Critical finding.
- **Vulnerable:** any open finding, but none Critical.
- **Safe:** no open findings.

### VulnerabilityFinding

`image` (ObjectId reference), `cveId`, `severity`, `packageName`, `installedVersion`, `fixedVersion`,
`target`, `description`, `resolutionStatus`, `firstDetectedAt`, `lastDetectedAt`, `resolvedAt`, and timestamps.

A finding is uniquely identified by image, CVE, package, installed version, and report target.
The same CVE in different packages/layers/versions remains a distinct finding. Severity is Critical, High, Medium, or Low.

### SbomComponent

`image` (ObjectId reference), `name`, `version`, `type` (a CycloneDX component type), `purl`, `supplier`,
`licenses` (strings: SPDX ids, names, or expressions), and timestamps. A component is uniquely identified by
image, name, version, and purl. `ContainerImage.sbomGeneratedAt` records when its components were last replaced;
it is `null` for images that have no SBOM yet.

A component is **vulnerable** when an open finding for the same image has the same package name and installed
version. Matching is exact and deliberately simple; it does not interpret purls or version ranges.

## API contract

### `GET /api/dashboard/stats`

```json
{
  "totalImages": 1,
  "criticalVulnerabilities": 1,
  "openFindings": 3,
  "complianceScore": 0
}
```

Critical vulnerabilities means **open Critical findings**, not globally distinct CVE identifiers.
Compliance is the rounded percentage of images with zero open findings. An empty inventory returns 100%;
the dashboard should display "No images scanned" rather than treating that as evidence of compliance.
This is a portfolio indicator, not a regulatory certification or policy evaluation.

### `GET /api/images`

Returns `{ "images": [...] }`, most recently scanned first. Each image includes its database `_id`,
model fields, `openFindings`, `vulnerabilityBreakdown` with all four severity keys, and `findings`.
Each finding includes its `_id` and model fields. Dates are ISO 8601 strings.
Breakdowns count **only Open** findings; the findings array includes Fixed history, sorted by severity then CVE ID.
This MVP lists the complete inventory; add pagination before using large production inventories.

### `POST /api/scan/simulate`

An empty JSON object generates three synthetic findings for `ubi9:latest`.
To choose another image:

```json
{ "imageName": "alpine", "tag": "3.20" }
```

To ingest a supported Trivy-shaped snapshot:

```json
{
  "imageName": "registry.example.com/team/alpine",
  "tag": "3.20",
  "report": {
    "Results": [
      {
        "Target": "alpine:3.20 (alpine 3.20)",
        "Vulnerabilities": [
          {
            "VulnerabilityID": "CVE-2024-1234",
            "Severity": "HIGH",
            "PkgName": "openssl",
            "InstalledVersion": "3.0.0",
            "FixedVersion": "3.0.14",
            "Description": "Synthetic example finding."
          }
        ]
      }
    ]
  }
}
```

Response (HTTP 200): `{ "image": <saved image>, "scannedAt": <ISO date>, "simulated": true|false, "openFindings": <number>, "sbomComponents": <number|null> }`.
`simulated: false` only means a report was supplied; it does **not** attest that a real scanner produced it.
`sbomComponents` is the number of components stored, or `null` when the SBOM was left unchanged.

Each submitted report is a **complete snapshot** of that image/tag, not an incremental update.
Absent findings become Fixed; present findings become Open, including recurring findings.
`fixedVersion` is advice from the submitted report; it does not automatically mark a finding Fixed.
Image and findings changes commit together in a MongoDB transaction.
Identical repeated scans do not duplicate images/findings; concurrent new-image conflicts return a retryable 409.

To mark all findings resolved:

```json
{ "imageName": "ubi9", "tag": "latest", "report": { "Results": [] } }
```

`Vulnerabilities: null`, an omitted Vulnerabilities array, or an empty array also represents a clean target.
Only CVE identifiers and CRITICAL/HIGH/MEDIUM/LOW severities are supported. Unsupported identifiers and
UNKNOWN severities return 422 instead of silently discarding findings. Each finding needs `Description` or `Title`;
`FixedVersion` is optional. Additional Trivy metadata is ignored. Conflicting duplicates return 422.
Reports are limited to 1 MB, 100 targets, and 2,000 findings per target. Do not submit partial/failed scans as clean snapshots.

### SBOM (software bill of materials)

A simulated scan (no `report`) also generates a synthetic SBOM of eight components, three of which match the
synthetic findings. To import your own, add a CycloneDX 1.x document as `sbom`; only `bomFormat`, `specVersion`,
and `components` (`type`, `name`, and optionally `version`, `purl`, `supplier.name`, `licenses`) are read:

```json
{
  "imageName": "alpine",
  "tag": "3.20",
  "report": { "Results": [] },
  "sbom": {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "components": [
      {
        "type": "library", "name": "openssl", "version": "3.0.0",
        "purl": "pkg:apk/alpine/openssl@3.0.0",
        "licenses": [{ "license": { "id": "Apache-2.0" } }]
      }
    ]
  }
}
```

A supplied SBOM is a complete snapshot: it **replaces** the image's components, in the same transaction as the
findings, so a failed write leaves both untouched. A scan whose `report` has no `sbom` keeps the existing components.
Exact duplicates collapse; the same identity with different details returns 422 (`CONFLICTING_COMPONENTS`).
Limited to 5,000 components. Anything outside the fields above is ignored.

- `GET /api/sbom/summary` returns `totalComponents`, `uniqueComponents`, `imagesWithSbom`, `vulnerableComponents`,
  `componentsWithoutLicense`, `licenseCount`, and the five most common `topLicenses` (`{ license, count }`).
- `GET /api/images/:id/sbom` returns `{ image, components, summary }`. Each component includes `licenses`,
  `openFindings`, and a `vulnerabilities` breakdown by severity. An image with no SBOM returns an empty list
  and `image.sbomGeneratedAt: null`.
- `GET /api/images/:id/sbom/export` downloads a CycloneDX 1.5 JSON document (`<image>-<tag>.cdx.json`) with the
  components and the image's **open** findings as `vulnerabilities` that reference them. It returns 404
  (`SBOM_NOT_AVAILABLE`) when the image has no SBOM. A malformed id returns 400 (`INVALID_IMAGE_ID`) and an
  unknown one 404 (`IMAGE_NOT_FOUND`).

Exported licenses are mapped to an SPDX `id` when the value looks like one, to an `expression` when it contains
`AND`, `OR`, or `WITH`, and to a free-text `name` otherwise. The simulated data is synthetic, and the export is
not validated against the CycloneDX JSON schema. The summary and detail endpoints load their data in memory,
which suits this MVP but needs pagination for large inventories.

### Errors and health

All API errors have `{ "error": { "code": "...", "message": "...", "details": [...] } }`;
`details` is only present for validation failures. Internal details are logged, not returned to clients.

- 400: malformed JSON or a malformed image id.
- 404: unknown endpoint, image, or missing SBOM.
- 409: concurrent unique-index conflict; retry the scan.
- 413: body exceeds 1 MB.
- 422: invalid report or SBOM, or conflicting duplicate findings or components.
- 429: scan rate limit; honor `Retry-After`.
- 503: database unavailable.
- 500: unexpected failure.

`GET /api/health` returns `{ "status": "ok" }` (200) when Mongoose is connected, otherwise
`{ "status": "unavailable" }` (503). It is a connection-readiness signal, not an active database round-trip.

## Tests

```powershell
npm test
```

Integration tests use an isolated, temporary single-node MongoDB replica set and never use `MONGODB_URI`
or your application database. The test helper downloads a MongoDB binary on first use.
To use an existing Windows installation instead:

```powershell
$env:MONGOMS_SYSTEM_BINARY = (Get-Command mongod).Source
$env:MONGOMS_SYSTEM_BINARY_VERSION_CHECK = 'false'
npm test
```

Tests verify persisted API responses, severity breakdowns, compliance math, idempotency,
fixed/reopened lifecycle, snapshot resolution, concurrent rescans, duplicate identity, transaction rollback,
invalid input, JSON errors, size limits, CORS headers, scan throttling, configuration errors,
database-unavailable responses, and the actual server entry point starting and serving requests.
SBOM tests cover generation, CycloneDX import and replacement, vulnerable-component matching, export
structure, validation errors, and rollback when a component write fails.
The root test command also runs frontend inventory/search/filter tests.
Run only those tests with `npm test --workspace client`.

## Deployment boundary

This is a production-oriented **portfolio MVP**, not a production security platform.
It includes validation, security headers, restricted browser CORS, rate limits, redacted structured logs,
atomic ingestion, indexes, readiness, and graceful shutdown.

Before exposing it beyond a trusted local environment, add authentication/authorization, tenant isolation,
auditable scan provenance, real scanner workers, immutable image digest identity, pagination,
retention policies, backups, monitoring, and TLS. CORS is not authentication; non-browser clients can access
and modify this unauthenticated API. Do not deploy it publicly as-is.
Rate limiting is in-memory per process. A multi-instance deployment needs a shared rate-limit store.
Reverse-proxy deployments must configure Express `trust proxy` for the exact trusted proxy topology;
the MVP deliberately does not blindly trust forwarded IP headers.
Use a secret manager and a transaction-capable MongoDB service for deployment.
