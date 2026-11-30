import { useEffect, useRef, useState } from 'react';
import {
  ArrowDownRight, ArrowUpRight, Box, Check, ChevronDown, CircleHelp,
  CirclePlus, Layers3, LoaderCircle, Moon, RefreshCw, Search, Shield,
  Sun, TriangleAlert, X,
} from 'lucide-react';
import { loadDashboard, runScan } from './api.js';
import Sbom from './Sbom.jsx';
import { filterFindings, filterImages, severityTotals, SEVERITIES } from './inventory.js';

const navigation = [
  { id: 'overview', title: 'Overview' },
  { id: 'images', title: 'Images' },
  { id: 'findings', title: 'Findings' },
  { id: 'sbom', title: 'SBOM' },
  { id: 'help', title: 'Help' },
];

const timestamp = (value) => new Intl.DateTimeFormat(undefined, {
  month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
}).format(new Date(value));

function Badge({ value }) {
  return <span className={`badge badge-${value.toLowerCase()}`}><span aria-hidden="true" />{value}</span>;
}

function ScanDialog({ onClose, onSubmit, scanning }) {
  const dialogRef = useRef(null);
  const [imageName, setImageName] = useState('ubi9');
  const [tag, setTag] = useState('latest');
  const [error, setError] = useState('');

  useEffect(() => {
    const dialog = dialogRef.current;
    dialog.showModal();
    return () => dialog.close();
  }, []);

  async function submit(event) {
    event.preventDefault();
    setError('');
    try {
      await onSubmit(imageName.trim(), tag.trim());
    } catch (failure) {
      setError(failure.message);
    }
  }

  return (
    <dialog ref={dialogRef} className="scan-dialog" aria-labelledby="scan-title"
      onCancel={(event) => { if (scanning) event.preventDefault(); else onClose(); }}>
      <form onSubmit={submit}>
        <div className="dialog-heading">
          <div><p className="section-label">SIMULATION</p><h2 id="scan-title">New scan</h2></div>
          <button type="button" className="icon-button" aria-label="Close scan dialog" disabled={scanning} onClick={onClose}><X size={19} /></button>
        </div>
        <p className="dialog-note">Synthetic findings only. No container is scanned.</p>
        <label className="field-label" htmlFor="image-name">Image name</label>
        <input id="image-name" className="input field-input" value={imageName} onChange={(event) => setImageName(event.target.value)}
          required maxLength={255} disabled={scanning} autoFocus placeholder="registry.example.com/team/alpine" />
        <label className="field-label" htmlFor="image-tag">Tag</label>
        <input id="image-tag" className="input field-input" value={tag} onChange={(event) => setTag(event.target.value)}
          required maxLength={128} disabled={scanning} />
        {error && <p role="alert" className="notice error dialog-error">{error}</p>}
        <div className="dialog-actions">
          <button type="button" className="button secondary" onClick={onClose} disabled={scanning}>Cancel</button>
          <button type="submit" className="button primary" disabled={scanning}>
            {scanning && <LoaderCircle className="animate-spin" size={16} />}
            {scanning ? 'Scanning...' : 'Run simulation'}
          </button>
        </div>
      </form>
    </dialog>
  );
}

function Help() {
  return (
    <section className="help-page" aria-labelledby="help-title">
      <div className="section-heading"><div><p className="section-label">THE BASICS</p><h2 id="help-title">A little context</h2></div><CircleHelp size={24} aria-hidden="true" /></div>
      <div className="help-grid">
        <article><span>01</span><h3>Scans are simulated</h3><p>New scans generate synthetic findings; no image is pulled or scanned. The example CVEs and fixes are not security advisories.</p></article>
        <article><span>02</span><h3>Reading the inventory</h3><p>Critical means an image has an open Critical finding. Vulnerable means it has other open findings. Safe means it has none.</p></article>
        <article><span>03</span><h3>Compliance score</h3><p>The percentage of images without open findings. This is an inventory indicator, not a certification. An empty inventory shows N/A.</p></article>
        <article><span>04</span><h3>Finding history</h3><p>Scans replace the image's finding snapshot. Missing findings become Fixed; recurring findings reopen. Use the resolution filter to see history.</p></article>
        <article><span>05</span><h3>Keeping data fresh</h3><p>The dashboard refreshes after a scan. Use Refresh to load changes made elsewhere. If the API is unavailable, the last loaded data stays visible with a warning.</p></article>
        <article><span>06</span><h3>Bill of materials</h3><p>The SBOM lists the packages inside an image. A component is flagged when an open finding matches its name and version. Export it as CycloneDX 1.5 JSON.</p></article>
      </div>
    </section>
  );
}

export default function App() {
  const [view, setView] = useState('overview');
  const [theme, setTheme] = useState('light');
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [scanOpen, setScanOpen] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [updatedAt, setUpdatedAt] = useState(null);
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('All');
  const [severity, setSeverity] = useState('All');
  const [resolution, setResolution] = useState('Open');
  const requestId = useRef(0);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  async function refresh(signal) {
    const id = ++requestId.current;
    setLoading(true);
    setError('');
    try {
      const next = await loadDashboard(signal);
      if (id === requestId.current) {
        setData(next);
        setUpdatedAt(new Date().toISOString());
      }
    } catch (failure) {
      if (failure.name !== 'AbortError' && id === requestId.current) {
        setError(`Unable to refresh: ${failure.message}`);
      }
    } finally {
      if (id === requestId.current) setLoading(false);
    }
  }

  useEffect(() => {
    const controller = new AbortController();
    refresh(controller.signal);
    return () => controller.abort();
  }, []);

  function navigate(next) {
    setView(next);
    setSearch('');
  }

  async function scan(imageName, tag) {
    setScanning(true);
    setNotice('');
    try {
      const result = await runScan(imageName, tag);
      setScanOpen(false);
      setNotice(`${imageName}:${tag} scanned · ${result.openFindings} open findings`);
      await refresh();
    } finally {
      setScanning(false);
    }
  }

  const images = data?.images ?? [];
  const totals = severityTotals(images);
  const imageRows = filterImages(images, search, status);
  const findingRows = filterFindings(images, search, severity, resolution);
  const unavailable = !data;
  const metric = (name) => data ? data.stats[name].toLocaleString() : '—';
  const showingFindings = view === 'findings';
  const rows = showingFindings ? findingRows : imageRows;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <button className="brand" onClick={() => navigate('overview')} aria-label="Sentinel home">
            <span className="brand-mark"><Shield size={20} strokeWidth={2.2} /></span>
            <span>sentinel<span className="brand-period">.</span></span>
          </button>
          <nav aria-label="Main navigation" className="navigation">
            {navigation.map(({ id, title }) => (
              <button key={id} className={`nav-item ${view === id ? 'active' : ''}`} onClick={() => navigate(id)}
                aria-current={view === id ? 'page' : undefined}>
                {title}{id === 'findings' && data && <span className="nav-count">{data.stats.openFindings}</span>}
              </button>
            ))}
          </nav>
          <div className="top-actions">
            <button className="demo-label" onClick={() => navigate('help')} aria-label="About simulated scans"><span />Demo data</button>
            <span className={`connection ${error ? 'connection-error' : ''}`}><span />{error ? 'API unavailable' : data ? 'Connected' : 'Connecting'}</span>
            <button className="icon-button theme-button" aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>
              {theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}
            </button>
          </div>
        </div>
      </header>

      <main className="content">
        <div className="page-heading">
          <div>
            <p className="section-label">WORKSPACE <span>/</span> {navigation.find((item) => item.id === view).title.toUpperCase()}</p>
            <h1>{view === 'overview' ? 'Security overview' : navigation.find((item) => item.id === view).title}</h1>
          </div>
          {view !== 'help' && <div className="heading-actions">
            <button className="icon-button refresh-button" onClick={() => refresh()} disabled={loading || scanning} aria-label="Refresh dashboard">
              <RefreshCw size={17} className={loading ? 'animate-spin' : ''} />
            </button>
            <button className="button primary" onClick={() => { setNotice(''); setScanOpen(true); }} disabled={scanning || loading}>
              <CirclePlus size={17} />New scan
            </button>
          </div>}
        </div>

        {error && <div role="alert" className="notice error"><TriangleAlert size={18} /><span>{error}{data && ' Showing previously loaded data.'}</span><button onClick={() => refresh()} disabled={loading}>Retry</button></div>}
        {notice && <div role="status" className="notice success"><Check size={18} /><span>{notice}</span><button className="dismiss" onClick={() => setNotice('')} aria-label="Dismiss notification"><X size={17} /></button></div>}

        {view === 'help' ? <Help /> : view === 'sbom' ? <Sbom images={images} refreshKey={updatedAt} /> : <>
          {view === 'overview' && <>
            <section aria-label="Security summary" className="summary">
              <article className="summary-item"><span className="summary-index">01 / INVENTORY</span><p className="summary-value">{metric('totalImages')}</p><h2>Scanned images</h2><Box className="summary-icon" size={20} aria-hidden="true" /></article>
              <article className="summary-item"><span className="summary-index">02 / PRIORITY</span><p className="summary-value critical-text">{metric('criticalVulnerabilities')}</p><h2>Critical findings</h2><TriangleAlert className="summary-icon" size={20} aria-hidden="true" /></article>
              <article className="summary-item"><span className="summary-index">03 / TRACKING</span><p className="summary-value">{metric('openFindings')}</p><h2>Open findings</h2><Shield className="summary-icon" size={20} aria-hidden="true" /></article>
              <article className="summary-item"><span className="summary-index">04 / POSTURE</span><p className="summary-value">{data ? data.stats.totalImages ? `${data.stats.complianceScore}%` : 'N/A' : '—'}</p><h2>Compliance <button className="inline-help" onClick={() => navigate('help')} aria-label="About compliance"><CircleHelp size={14} /></button></h2><ArrowUpRight className="summary-icon" size={20} aria-hidden="true" /></article>
            </section>

            <section className="severity-section" aria-labelledby="severity-title">
              <div className="severity-header"><div><p className="section-label">OPEN FINDINGS</p><h2 id="severity-title">By severity</h2></div><button className="text-link" onClick={() => { navigate('findings'); setSeverity('All'); setResolution('Open'); }}>View findings <ArrowUpRight size={16} /></button></div>
              <div className="severity-grid">
                {SEVERITIES.map((level) => <button key={level} className={`severity-tile severity-${level.toLowerCase()}`} onClick={() => { navigate('findings'); setSeverity(level); setResolution('Open'); }}>
                  <span className="severity-name"><span className="severity-dot" />{level}</span>
                  <span className="severity-number">{unavailable ? '—' : totals[level]}<ArrowUpRight size={16} /></span>
                </button>)}
              </div>
            </section>
          </>}

          <section className="inventory-section" aria-labelledby="table-title" aria-busy={loading}>
            <div className="table-heading">
              <div className="table-title"><div className="table-title-icon">{showingFindings ? <Shield size={19} /> : <Layers3 size={19} />}</div>
                <div><p className="section-label">{showingFindings ? 'VULNERABILITIES' : 'INVENTORY'}</p><h2 id="table-title">{showingFindings ? 'Findings' : 'Container images'} <span className="item-count">{unavailable ? '—' : rows.length}</span></h2></div>
              </div>
              <div className="table-controls">
                <label className="search-box"><Search size={16} /><input aria-label={showingFindings ? 'Search findings' : 'Search images'} placeholder={showingFindings ? 'Search findings' : 'Search images'} value={search} onChange={(event) => setSearch(event.target.value)} /></label>
                {showingFindings ? <>
                  <select className="input" aria-label="Filter severity" value={severity} onChange={(event) => setSeverity(event.target.value)}><option value="All">All severities</option>{SEVERITIES.map((level) => <option key={level}>{level}</option>)}</select>
                  <select className="input" aria-label="Filter resolution" value={resolution} onChange={(event) => setResolution(event.target.value)}><option>Open</option><option>Fixed</option><option>All</option></select>
                </> : <select className="input" aria-label="Filter image status" value={status} onChange={(event) => setStatus(event.target.value)}><option value="All">All statuses</option><option>Critical</option><option>Vulnerable</option><option>Safe</option></select>}
              </div>
            </div>
            <div className="table-scroll">
              {showingFindings ? <table><caption className="sr-only">Vulnerability findings with package and resolution details</caption><thead><tr><th>FINDING</th><th>SEVERITY</th><th>IMAGE</th><th>PACKAGE</th><th>FIX AVAILABLE</th><th>STATUS</th></tr></thead>
                <tbody>{findingRows.map((finding) => <tr key={finding._id}>
                  <td><details className="finding-details"><summary><span className="finding-id">{finding.cveId}</span><ChevronDown size={14} aria-hidden="true" /></summary><p>{finding.description}</p><p>Target: {finding.target}</p></details></td>
                  <td><Badge value={finding.severity} /></td><td><span className="image-name">{finding.imageName}</span><span className="image-tag">:{finding.imageTag}</span></td>
                  <td><span className="image-name">{finding.packageName}</span><span className="image-tag">{finding.installedVersion}</span></td><td className="mono">{finding.fixedVersion || '—'}</td>
                  <td><Badge value={finding.resolutionStatus} /></td>
                </tr>)}</tbody></table> : <table><caption className="sr-only">Container images and active vulnerability counts</caption><thead><tr><th>IMAGE</th><th>STATUS</th><th>OPEN BY SEVERITY</th><th>LAST SCANNED</th><th><span className="sr-only">Findings</span></th></tr></thead>
                <tbody>{imageRows.map((image) => <tr key={image._id}>
                  <td><div className="image-cell"><span className="image-icon"><Box size={18} /></span><div><span className="image-name">{image.name}</span><span className="image-tag">:{image.tag}</span></div></div></td>
                  <td><Badge value={image.securityStatus} /></td>
                  <td><div className="count-list">{SEVERITIES.map((level) => <span key={level} className={`count-badge count-${level.toLowerCase()}`} aria-label={`${image.vulnerabilityBreakdown[level]} ${level} open findings`} title={`${image.vulnerabilityBreakdown[level]} ${level} open findings`}><span aria-hidden="true">{level[0]}</span>{image.vulnerabilityBreakdown[level]}</span>)}</div></td>
                  <td className="date-cell">{timestamp(image.lastScannedAt)}</td>
                  <td><button className="text-link row-link" onClick={() => { navigate('findings'); setSearch(`${image.name}:${image.tag}`); setSeverity('All'); setResolution('Open'); }}>{image.openFindings} open <ArrowUpRight size={15} /></button></td>
                </tr>)}</tbody></table>}
            </div>
            {(unavailable || !rows.length) && <div className="empty-state">
              {loading ? <LoaderCircle size={23} className="animate-spin" /> : <Search size={23} />}
              <p>{loading ? 'Loading inventory...' : unavailable ? 'Inventory unavailable' : !images.length ? 'No images scanned yet' : 'No matching results'}</p>
            </div>}
            <div className="table-footer"><span>{loading ? 'Refreshing...' : unavailable ? 'No data loaded' : `${rows.length} ${showingFindings ? 'findings' : 'images'}`}</span>
              <span>{updatedAt ? `Updated ${timestamp(updatedAt)}` : 'Not yet synced'}</span></div>
          </section>
          <div className="bottom-note"><span><span className="demo-dot" />SIMULATED SCANS</span><button onClick={() => navigate('help')}>About this demo <ArrowDownRight size={14} /></button></div>
        </>}
      </main>
      {scanOpen && <ScanDialog onClose={() => setScanOpen(false)} onSubmit={scan} scanning={scanning} />}
    </div>
  );
}
