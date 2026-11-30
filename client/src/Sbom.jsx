import { useEffect, useState } from 'react';
import { Download, LoaderCircle, Package, Scale, Search, TriangleAlert, FileQuestion } from 'lucide-react';
import { exportSbom, loadSbom } from './api.js';
import { filterComponents, SEVERITIES } from './inventory.js';

const timestamp = (value) => new Intl.DateTimeFormat(undefined, {
  month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
}).format(new Date(value));

function Licenses({ licenses }) {
  if (!licenses.length) {
    return <span className="badge badge-medium"><span aria-hidden="true" />Not declared</span>;
  }
  return (
    <span className="license-list" title={licenses.join(', ')}>
      <span className="license-chip">{licenses[0]}</span>
      {licenses.length > 1 && <span className="license-more">+{licenses.length - 1}</span>}
    </span>
  );
}

export default function Sbom({ images, refreshKey }) {
  const [selected, setSelected] = useState('');
  const [data, setData] = useState({ summary: null, detail: null });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);
  const [exporting, setExporting] = useState(false);
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState('All');

  const imageId = images.some((image) => image._id === selected)
    ? selected
    : (images.find((image) => image.sbomGeneratedAt) ?? images[0])?._id ?? '';

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError('');
    loadSbom(imageId, controller.signal)
      .then(setData)
      .catch((failure) => {
        if (failure.name !== 'AbortError') setError(`Unable to load the SBOM: ${failure.message}`);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [imageId, refreshKey, attempt]);

  async function download() {
    setExporting(true);
    setError('');
    try {
      const bom = await exportSbom(imageId);
      const url = URL.createObjectURL(new Blob([JSON.stringify(bom, null, 2)], { type: 'application/json' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = `${bom.metadata.component.name}-${bom.metadata.component.version}.cdx.json`.replace(/[^\w.-]+/g, '_');
      document.body.append(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (failure) {
      setError(`Unable to export the SBOM: ${failure.message}`);
    } finally {
      setExporting(false);
    }
  }

  const { summary } = data;
  const detail = data.detail?.image._id === imageId ? data.detail : null;
  const rows = detail ? filterComponents(detail.components, search, filter) : [];
  const hasSbom = Boolean(detail?.image.sbomGeneratedAt);
  const metric = (value) => summary ? value.toLocaleString() : '—';

  let emptyMessage = null;
  if (loading && !detail) emptyMessage = 'Loading components...';
  else if (!images.length) emptyMessage = 'Scan an image to generate its SBOM';
  else if (detail && !hasSbom) emptyMessage = 'No SBOM for this image yet. Run a new scan to generate one.';
  else if (detail && !rows.length) emptyMessage = 'No matching components';

  return (
    <>
      {error && (
        <div role="alert" className="notice error">
          <TriangleAlert size={18} /><span>{error}</span>
          <button onClick={() => setAttempt((value) => value + 1)} disabled={loading}>Retry</button>
        </div>
      )}

      <section aria-label="SBOM summary" className="summary">
        <article className="summary-item"><span className="summary-index">01 / COMPONENTS</span><p className="summary-value">{metric(summary?.totalComponents)}</p><h2>Total components</h2><Package className="summary-icon" size={20} aria-hidden="true" /></article>
        <article className="summary-item"><span className="summary-index">02 / EXPOSURE</span><p className="summary-value critical-text">{metric(summary?.vulnerableComponents)}</p><h2>Vulnerable components</h2><TriangleAlert className="summary-icon" size={20} aria-hidden="true" /></article>
        <article className="summary-item"><span className="summary-index">03 / LICENSES</span><p className="summary-value">{metric(summary?.licenseCount)}</p><h2>Distinct licenses</h2><Scale className="summary-icon" size={20} aria-hidden="true" /></article>
        <article className="summary-item"><span className="summary-index">04 / GAPS</span><p className="summary-value">{metric(summary?.componentsWithoutLicense)}</p><h2>No license declared</h2><FileQuestion className="summary-icon" size={20} aria-hidden="true" /></article>
      </section>

      {Boolean(summary?.topLicenses.length) && (
        <div className="license-row" aria-label="Most common licenses">
          <span className="section-label">TOP LICENSES</span>
          {summary.topLicenses.map(({ license, count }) => (
            <span key={license} className="license-chip">{license}<b>{count}</b></span>
          ))}
        </div>
      )}

      <section className="inventory-section" aria-labelledby="sbom-title" aria-busy={loading}>
        <div className="table-heading">
          <div className="table-title">
            <div className="table-title-icon"><Package size={19} /></div>
            <div>
              <p className="section-label">BILL OF MATERIALS</p>
              <h2 id="sbom-title">Components <span className="item-count">{detail ? rows.length : '—'}</span></h2>
            </div>
          </div>
          <div className="table-controls">
            <select className="input" aria-label="Select image" value={imageId} onChange={(event) => { setSelected(event.target.value); setSearch(''); setFilter('All'); }} disabled={!images.length}>
              {images.map((image) => <option key={image._id} value={image._id}>{image.name}:{image.tag}{image.sbomGeneratedAt ? '' : ' (no SBOM)'}</option>)}
            </select>
            <label className="search-box"><Search size={16} /><input aria-label="Search components" placeholder="Search components" value={search} onChange={(event) => setSearch(event.target.value)} /></label>
            <select className="input" aria-label="Filter components" value={filter} onChange={(event) => setFilter(event.target.value)}>
              <option value="All">All components</option><option>Vulnerable</option><option>No license</option>
            </select>
            <button className="button secondary export-button" onClick={download} disabled={!hasSbom || exporting}>
              {exporting ? <LoaderCircle size={16} className="animate-spin" /> : <Download size={16} />}
              Export CycloneDX
            </button>
          </div>
        </div>
        <div className="table-scroll">
          <table>
            <caption className="sr-only">Software components of the selected image with licenses and open findings</caption>
            <thead><tr><th>COMPONENT</th><th>TYPE</th><th>LICENSE</th><th>OPEN FINDINGS</th></tr></thead>
            <tbody>
              {rows.map((component) => (
                <tr key={component._id}>
                  <td title={component.purl || undefined}>
                    <span className="image-name">{component.name}</span>
                    <span className="image-tag">{component.version || 'no version'}</span>
                  </td>
                  <td className="date-cell">{component.type}</td>
                  <td><Licenses licenses={component.licenses} /></td>
                  <td>
                    {component.openFindings ? (
                      <div className="count-list">
                        {SEVERITIES.filter((level) => component.vulnerabilities[level]).map((level) => (
                          <span key={level} className={`count-badge count-${level.toLowerCase()}`} aria-label={`${component.vulnerabilities[level]} ${level} open findings`} title={`${component.vulnerabilities[level]} ${level} open findings`}>
                            <span aria-hidden="true">{level[0]}</span>{component.vulnerabilities[level]}
                          </span>
                        ))}
                      </div>
                    ) : <span className="date-cell">None</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {emptyMessage && (
          <div className="empty-state">
            {loading && !detail ? <LoaderCircle size={23} className="animate-spin" /> : <Search size={23} />}
            <p>{emptyMessage}</p>
          </div>
        )}
        <div className="table-footer">
          <span>{detail ? `${rows.length} of ${detail.summary.total} components` : loading ? 'Loading...' : 'No data loaded'}</span>
          <span>{hasSbom ? `Generated ${timestamp(detail.image.sbomGeneratedAt)}` : 'Not generated'}</span>
        </div>
      </section>
    </>
  );
}
