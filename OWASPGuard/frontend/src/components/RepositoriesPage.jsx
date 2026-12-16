import { useState, useEffect, useCallback, useRef } from 'react'
import { useAuth } from './AuthContext'
import { getApiBase, runScan, connectGitHub, getScanQueueStatus, getScanQueueHistory, forceEnqueueRepo, cancelQueueEntry, resetStuckQueueEntries } from '../api'
import { VulnerabilityModal } from './VulnerabilityModal'
import { useRefreshTick, RefreshIndicator } from './DataRefreshContext'
import { ScannerPipelineSelector, SCANNER_PIPELINES } from './ScannerPipelineSelector'

/* ── SVG Icons ── */
const RepoIcon = () => (
  <svg viewBox="0 0 16 16" width="20" height="20" fill="currentColor">
    <path d="M2 2.5A2.5 2.5 0 014.5 0h8.75a.75.75 0 01.75.75v12.5a.75.75 0 01-.75.75h-2.5a.75.75 0 110-1.5h1.75v-2h-8a1 1 0 00-.714 1.7.75.75 0 01-1.072 1.05A2.495 2.495 0 012 11.5v-9zm10.5-1h-8a1 1 0 00-1 1v6.708A2.486 2.486 0 014.5 9h8.5V1.5zM5 12.25v3.25a.25.25 0 00.4.2l1.45-1.087a.25.25 0 01.3 0L8.6 15.7a.25.25 0 00.4-.2v-3.25a.25.25 0 00-.25-.25h-3.5a.25.25 0 00-.25.25z"/>
  </svg>
)
const PackageIcon = () => (
  <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
    <line x1="16.5" y1="9.4" x2="7.5" y2="4.21" />
    <path d="M21 16V8a2 2 0 00-1-1.73l-7-4a2 2 0 00-2 0l-7 4A2 2 0 003 8v8a2 2 0 001 1.73l7 4a2 2 0 002 0l7-4A2 2 0 0021 16z" />
    <polyline points="3.27 6.96 12 12.01 20.73 6.96" />
    <line x1="12" y1="22.08" x2="12" y2="12" />
  </svg>
)
const CheckCircleIcon = () => (
  <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
    <path d="M22 11.08V12a10 10 0 11-5.93-9.14" />
    <polyline points="22 4 12 14.01 9 11.01" />
  </svg>
)
const ArrowLeftIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <line x1="19" y1="12" x2="5" y2="12" /><polyline points="12 19 5 12 12 5" />
  </svg>
)
const LinkIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M10 13a5 5 0 007.54.54l3-3a5 5 0 00-7.07-7.07l-1.72 1.71" />
    <path d="M14 11a5 5 0 00-7.54-.54l-3 3a5 5 0 007.07 7.07l1.71-1.71" />
  </svg>
)
const ScanIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <circle cx="11" cy="11" r="8" /><line x1="21" y1="21" x2="16.65" y2="16.65" />
  </svg>
)

export function RepositoriesPage() {
  const { token, user } = useAuth()
  const [repos, setRepos] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [showAddForm, setShowAddForm] = useState(false)
  const [newRepoUrl, setNewRepoUrl] = useState('')
  const [adding, setAdding] = useState(false)

  // GitHub connect state
  const [showConnectForm, setShowConnectForm] = useState(false)
  const [githubPat, setGithubPat] = useState('')
  const [connecting, setConnecting] = useState(false)
  const [connectResult, setConnectResult] = useState(null)

  // Detail view state
  const [selectedRepo, setSelectedRepo] = useState(null)
  const [repoFindings, setRepoFindings] = useState([])
  const [repoSeverity, setRepoSeverity] = useState({})
  const [detailLoading, setDetailLoading] = useState(false)
  const [selectedVulnId, setSelectedVulnId] = useState(null)
  const [selectedVulnData, setSelectedVulnData] = useState(null)

  // Repos list filter/sort state
  const [repoSearch, setRepoSearch] = useState('')
  const [repoSortField, setRepoSortField] = useState('last_scan')   // last_scan | name | finding_count | scan_count
  const [repoSortDir, setRepoSortDir] = useState('desc')            // asc | desc
  const [repoPlatform, setRepoPlatform] = useState('all')           // all | github | local

  // Detail view findings filter state
  const [findingSearch, setFindingSearch] = useState('')
  const [findingSeverity, setFindingSeverity] = useState('all')
  const [findingSortField, setFindingSortField] = useState('severity')
  const [findingSortDir, setFindingSortDir] = useState('desc')

  // Custom scan state
  const [showCustomScan, setShowCustomScan] = useState(false)
  const [customScanUrl, setCustomScanUrl] = useState('')
  const [customScanBranch, setCustomScanBranch] = useState('')
  const [customScanToken, setCustomScanToken] = useState('')
  const [customScanComponents, setCustomScanComponents] = useState(
    () => SCANNER_PIPELINES.map(({ id }) => id),
  )
  const [scanning, setScanning] = useState(false)
  const [scanProgress, setScanProgress] = useState(0)
  const [scanPhase, setScanPhase] = useState('')
  const [scanResults, setScanResults] = useState(null)
  const scanTimerRef = useRef(null)

  const tick = useRefreshTick()

  useEffect(() => {
    fetchRepos()
  }, [token, tick]) // eslint-disable-line react-hooks/exhaustive-deps

  // Cleanup scan timer on unmount
  useEffect(() => {
    return () => {
      if (scanTimerRef.current) clearInterval(scanTimerRef.current)
    }
  }, [])

  const fetchRepos = async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await fetch(`${getApiBase()}/repos?_t=${Date.now()}`, {
        headers: {
          Authorization: `Bearer ${token}`,
          'Cache-Control': 'no-cache',
          'Pragma': 'no-cache',
        },
        cache: 'no-store',
      })
      if (!res.ok) throw new Error(`Error ${res.status}`)
      const data = await res.json()
      setRepos(Array.isArray(data) ? data : [])
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  const handleAddRepo = async (e) => {
    e.preventDefault()
    if (!newRepoUrl.trim()) return
    setAdding(true)
    setError(null)
    try {
      const res = await fetch(`${getApiBase()}/repos`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ name: newRepoUrl.trim(), platform: 'github' }),
      })
      if (!res.ok) {
        const d = await res.json().catch(() => ({}))
        throw new Error(d.detail || `Error ${res.status}`)
      }
      setNewRepoUrl('')
      setShowAddForm(false)
      fetchRepos()
    } catch (err) {
      setError(err.message)
    } finally {
      setAdding(false)
    }
  }

  const handleGitHubConnect = async (e) => {
    e.preventDefault()
    if (!githubPat.trim()) return
    setConnecting(true)
    setError(null)
    setConnectResult(null)
    try {
      const result = await connectGitHub(token, githubPat.trim())
      setConnectResult(result)
      setGithubPat('')
      fetchRepos() // Refresh repos list
    } catch (err) {
      setError(err.message)
    } finally {
      setConnecting(false)
    }
  }

  const handleRepoClick = async (repo) => {
    setSelectedRepo(repo)
    setDetailLoading(true)
    setRepoFindings([])
    setRepoSeverity({})
    try {
      const res = await fetch(`${getApiBase()}/repos/${repo.id}/findings?_t=${Date.now()}`, {
        headers: {
          Authorization: `Bearer ${token}`,
          'Cache-Control': 'no-cache',
          'Pragma': 'no-cache',
        },
        cache: 'no-store',
      })
      if (!res.ok) throw new Error(`Error ${res.status}`)
      const data = await res.json()
      setRepoFindings(data.findings || [])
      setRepoSeverity(data.severity_summary || {})
    } catch (err) {
      setError(err.message)
    } finally {
      setDetailLoading(false)
    }
  }

  const handleFindingClick = (finding) => {
    if (finding.id) {
      setSelectedVulnId(finding.id)
      setSelectedVulnData(null)
    } else {
      setSelectedVulnId(null)
      setSelectedVulnData(finding)
    }
  }

  // ── Custom Scan Handler ──
  const handleCustomScan = async (e) => {
    e.preventDefault()
    if (!customScanUrl.trim()) return
    setScanning(true)
    setScanProgress(0)
    setScanPhase('Cloning repository...')
    setScanResults(null)
    setError(null)

    // Simulated progress updates
    const pipelineLabels = Object.fromEntries(SCANNER_PIPELINES.map(({ id, label }) => [id, label]))
    const phases = [
      { at: 5, text: 'Cloning repository...' },
      ...customScanComponents.map((component, index) => ({
        at: 15 + index * (65 / customScanComponents.length),
        text: `Running ${pipelineLabels[component]} scan...`,
      })),
      { at: 90, text: 'Verifying findings and generating results...' },
    ]
    let phaseIdx = 0
    scanTimerRef.current = setInterval(() => {
      setScanProgress(prev => {
        const next = Math.min(prev + 1.5, 95)
        if (phaseIdx < phases.length && next >= phases[phaseIdx].at) {
          setScanPhase(phases[phaseIdx].text)
          phaseIdx++
        }
        return next
      })
    }, 500)

    try {
      const result = await runScan(undefined, {
        mode: 'github',
        repoUrl: customScanUrl.trim(),
        branch: customScanBranch.trim() || undefined,
        githubToken: customScanToken.trim() || undefined,
        components: customScanComponents,
        languages: ['python', 'javascript'],
        maxWorkers: 4,
        useOnlineCve: true,
      }, token)
      clearInterval(scanTimerRef.current)
      setScanProgress(100)
      setScanPhase('Scan complete!')
      setScanResults(result)
      fetchRepos() // Refresh to get updated scan counts
    } catch (err) {
      clearInterval(scanTimerRef.current)
      setScanProgress(0)
      setScanPhase('')
      setError(err.message)
    } finally {
      setScanning(false)
    }
  }

  const formatDate = (iso) => {
    if (!iso) return 'Never'
    const d = new Date(iso)
    const now = new Date()
    const diffMs = now - d
    const mins = Math.floor(diffMs / 60000)
    const hours = Math.floor(diffMs / 3600000)
    const days = Math.floor(diffMs / 86400000)
    if (mins < 1) return 'Just now'
    if (mins < 60) return `${mins}m ago`
    if (hours < 24) return `${hours}h ago`
    if (days < 7) return `${days}d ago`
    return d.toLocaleDateString()
  }

  const isAdminOrDev = user?.role === 'ADMIN' || user?.role === 'DEVELOPER'

  // ── Computed: filtered + sorted repo list ────────────────────────────────
  const SEV_ORDER = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 }
  const filteredRepos = repos
    .filter(r => {
      if (repoPlatform !== 'all' && (r.platform || 'github').toLowerCase() !== repoPlatform) return false
      if (repoSearch.trim()) {
        const q = repoSearch.toLowerCase()
        return (r.name || '').toLowerCase().includes(q)
      }
      return true
    })
    .sort((a, b) => {
      let av, bv
      if (repoSortField === 'name') { av = (a.name || '').toLowerCase(); bv = (b.name || '').toLowerCase() }
      else if (repoSortField === 'finding_count') { av = a.finding_count ?? 0; bv = b.finding_count ?? 0 }
      else if (repoSortField === 'scan_count') { av = a.scan_count ?? 0; bv = b.scan_count ?? 0 }
      else { av = a.last_scan ? new Date(a.last_scan).getTime() : 0; bv = b.last_scan ? new Date(b.last_scan).getTime() : 0 }
      if (av < bv) return repoSortDir === 'asc' ? -1 : 1
      if (av > bv) return repoSortDir === 'asc' ? 1 : -1
      return 0
    })

  // ── Computed: filtered + sorted detail findings ───────────────────────────
  const filteredFindings = repoFindings
    .filter(f => {
      if (findingSeverity !== 'all' && (f.severity || 'INFO').toUpperCase() !== findingSeverity) return false
      if (findingSearch.trim()) {
        const q = findingSearch.toLowerCase()
        return (f.description || '').toLowerCase().includes(q)
          || (f.file_path || '').toLowerCase().includes(q)
          || (f.vuln_type || '').toLowerCase().includes(q)
      }
      return true
    })
    .sort((a, b) => {
      let av, bv
      if (findingSortField === 'severity') {
        av = SEV_ORDER[(a.severity || 'INFO').toUpperCase()] ?? 0
        bv = SEV_ORDER[(b.severity || 'INFO').toUpperCase()] ?? 0
      } else if (findingSortField === 'file') {
        av = (a.file_path || '').toLowerCase(); bv = (b.file_path || '').toLowerCase()
      } else {
        av = a.line_number ?? 0; bv = b.line_number ?? 0
      }
      if (av < bv) return findingSortDir === 'asc' ? -1 : 1
      if (av > bv) return findingSortDir === 'asc' ? 1 : -1
      return 0
    })

  const toggleRepoSort = (field) => {
    if (repoSortField === field) setRepoSortDir(d => d === 'asc' ? 'desc' : 'asc')
    else { setRepoSortField(field); setRepoSortDir('desc') }
  }
  const toggleFindingSort = (field) => {
    if (findingSortField === field) setFindingSortDir(d => d === 'asc' ? 'desc' : 'asc')
    else { setFindingSortField(field); setFindingSortDir('desc') }
  }
  const sortArrow = (field, active) => active === field ? (
    (field === repoSortField ? repoSortDir : findingSortDir) === 'asc' ? ' ↑' : ' ↓'
  ) : ''

  // ════════ CUSTOM SCAN RESULTS VIEW ════════
  if (scanResults) {
    const findings = scanResults.findings || []
    const stats = scanResults.stats || {}
    const sevCounts = {}
    findings.forEach(f => {
      const sev = (f.severity || 'INFO').toUpperCase()
      sevCounts[sev] = (sevCounts[sev] || 0) + 1
    })

    return (
      <div className="repos-page">
        <div className="repos-header">
          <div>
            <button className="repos-back-btn" onClick={() => { setScanResults(null); setShowCustomScan(false) }}>
              <ArrowLeftIcon /> Back to Repositories
            </button>
            <h1 className="repos-title">Scan Results</h1>
            <p className="repos-subtitle">
              {customScanUrl} &middot; {findings.length} finding{findings.length !== 1 ? 's' : ''} &middot;
              {stats.scan_duration ? ` ${stats.scan_duration.toFixed(1)}s` : ''} &middot;
              {stats.files_scanned ? ` ${stats.files_scanned} files scanned` : ''}
            </p>
          </div>
        </div>

        <div className="summary-cards" style={{ marginBottom: 24 }}>
          {[
            { label: 'Total', value: findings.length, color: '#3182ce', className: 'card-total' },
            { label: 'Critical', value: sevCounts.CRITICAL || 0, color: '#e53e3e', className: 'card-critical' },
            { label: 'High', value: sevCounts.HIGH || 0, color: '#dd6b20', className: 'card-high' },
            { label: 'Medium', value: sevCounts.MEDIUM || 0, color: '#d69e2e', className: 'card-medium' },
            { label: 'Low', value: sevCounts.LOW || 0, color: '#38a169', className: 'card-low' },
          ].map((card) => (
            <div key={card.label} className={`card ${card.className}`} style={{ borderLeft: `3px solid ${card.color}` }}>
              <span className="card-label">{card.label}</span>
              <span className="card-value">{card.value}</span>
            </div>
          ))}
        </div>

        {findings.length === 0 ? (
          <div className="repos-empty">
            <span className="repos-empty-icon"><CheckCircleIcon /></span>
            <h3>No vulnerabilities found</h3>
            <p>This scan returned no findings — looks clean!</p>
          </div>
        ) : (
          <section className="violations-panel">
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>OWASP</th>
                    <th>File</th>
                    <th>Line</th>
                    <th>Description</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {findings.slice(0, 500).map((f, i) => (
                    <tr key={f.id || i} className="clickable-row" onClick={() => handleFindingClick(f)}>
                      <td>
                        <span className={`badge severity-${(f.severity || 'info').toLowerCase()}`}>
                          {(f.severity || 'N/A').toUpperCase()}
                        </span>
                      </td>
                      <td>{f.owasp_category || 'N/A'}</td>
                      <td className="file-cell">
                        {(f.file_path || '').split(/[/\\]/).pop() || 'N/A'}
                      </td>
                      <td>{f.line_number ?? 'N/A'}</td>
                      <td className="desc-cell">
                        {((f.description || '').length > 80
                          ? (f.description || '').slice(0, 80) + '\u2026'
                          : f.description || 'N/A')}
                      </td>
                      <td className="arrow-cell">&rarr;</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {selectedVulnId && (
          <VulnerabilityModal vulnId={selectedVulnId} onClose={() => setSelectedVulnId(null)} />
        )}
        {selectedVulnData && (
          <VulnerabilityModal vulnData={selectedVulnData} onClose={() => setSelectedVulnData(null)} />
        )}
      </div>
    )
  }

  // ════════ DETAIL VIEW ════════
  if (selectedRepo) {
  // Use server-side raw counts for the summary cards — same methodology as dashboard.
    // repoFindings.length is the deduplicated list (good for the table) but the
    // card totals must match the per-severity breakdown from severity_summary.
    const sevCounts = repoSeverity
    const totalFindings = Object.keys(sevCounts).length
      ? Object.values(sevCounts).reduce((a, b) => a + b, 0)
      : repoFindings.length
    return (
      <div className="repos-page">
        <div className="repos-header">
          <div>
            <button className="repos-back-btn" onClick={() => setSelectedRepo(null)}>
              <ArrowLeftIcon /> Back to Repositories
            </button>
            <h1 className="repos-title">{selectedRepo.name}</h1>
            <p className="repos-subtitle">
              Last scanned: {formatDate(selectedRepo.last_scan)} &middot; {totalFindings} finding{totalFindings !== 1 ? 's' : ''}
              &middot; {selectedRepo.scan_count || 0} scan{(selectedRepo.scan_count || 0) !== 1 ? 's' : ''} total
            </p>
          </div>
        </div>

        <div className="summary-cards" style={{ marginBottom: 24 }}>
          {[
            { label: 'Total', value: totalFindings, color: '#3182ce', className: 'card-total' },
            { label: 'Critical', value: sevCounts.CRITICAL || 0, color: '#e53e3e', className: 'card-critical' },
            { label: 'High', value: sevCounts.HIGH || 0, color: '#dd6b20', className: 'card-high' },
            { label: 'Medium', value: sevCounts.MEDIUM || 0, color: '#d69e2e', className: 'card-medium' },
            { label: 'Low', value: sevCounts.LOW || 0, color: '#38a169', className: 'card-low' },
          ].map((card) => (
            <div key={card.label} className={`card ${card.className}`} style={{ borderLeft: `3px solid ${card.color}` }}>
              <span className="card-label">{card.label}</span>
              <span className="card-value">{card.value}</span>
            </div>
          ))}
        </div>

        {detailLoading ? (
          <div className="repos-loading"><div className="spinner" /><p>Loading findings...</p></div>
        ) : repoFindings.length === 0 ? (
          <div className="repos-empty">
            <span className="repos-empty-icon"><CheckCircleIcon /></span>
            <h3>No vulnerabilities found</h3>
            <p>This repository has no findings from scans</p>
          </div>
        ) : (
          <section className="violations-panel">
            {/* ── Findings filter toolbar ── */}
            <div className="repos-toolbar" style={{marginBottom:12}}>
              <div className="repos-toolbar-left">
                <div className="repos-search-wrap">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" style={{position:'absolute',left:10,top:'50%',transform:'translateY(-50%)',opacity:0.45,pointerEvents:'none'}}><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
                  <input className="repos-search-input" type="text" placeholder="Search findings…"
                    value={findingSearch} onChange={e => setFindingSearch(e.target.value)} />
                </div>
                <div className="repos-sev-pills">
                  {['all','CRITICAL','HIGH','MEDIUM','LOW'].map(s => (
                    <button key={s}
                      className={`repos-sev-pill${findingSeverity === s ? ' active' : ''}${s !== 'all' ? ` sev-${s.toLowerCase()}` : ''}`}
                      onClick={() => setFindingSeverity(s)}>
                      {s === 'all' ? 'All' : s}
                    </button>
                  ))}
                </div>
              </div>
              <div className="repos-toolbar-right">
                <span className="repos-result-count">{filteredFindings.length} of {repoFindings.length} findings</span>
                <div className="repos-sort-group">
                  <span className="repos-sort-label">Sort</span>
                  {[{field:'severity',label:'Severity'},{field:'file',label:'File'},{field:'line',label:'Line'}].map(({field,label}) => (
                    <button key={field} className={`repos-sort-btn${findingSortField===field?' active':''}`}
                      onClick={() => toggleFindingSort(field)}>
                      {label}{findingSortField===field?(findingSortDir==='asc'?' ↑':' ↓'):''}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th style={{cursor:'pointer'}} onClick={() => toggleFindingSort('severity')}>
                      Severity{findingSortField==='severity'?(findingSortDir==='asc'?' ↑':' ↓'):''}
                    </th>
                    <th>Type</th>
                    <th style={{cursor:'pointer'}} onClick={() => toggleFindingSort('file')}>
                      File{findingSortField==='file'?(findingSortDir==='asc'?' ↑':' ↓'):''}
                    </th>
                    <th style={{cursor:'pointer'}} onClick={() => toggleFindingSort('line')}>
                      Line{findingSortField==='line'?(findingSortDir==='asc'?' ↑':' ↓'):''}
                    </th>
                    <th>Description</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFindings.length === 0 ? (
                    <tr><td colSpan={6} style={{textAlign:'center',padding:'32px',color:'var(--text-muted)'}}>
                      No findings match your filters
                    </td></tr>
                  ) : filteredFindings.map((f, i) => (
                    <tr key={f.id || i} className="clickable-row" onClick={() => handleFindingClick(f)}>
                      <td>
                        <span className={`badge severity-${(f.severity || 'info').toLowerCase()}`}>
                          {(f.severity || 'N/A').toUpperCase()}
                        </span>
                      </td>
                      <td>{f.scan_type || f.owasp_category || 'N/A'}</td>
                      <td className="file-cell">{(f.file_path || '').split(/[/\\]/).pop() || 'N/A'}</td>
                      <td>{f.line_number ?? 'N/A'}</td>
                      <td className="desc-cell">
                        {((f.description || '').length > 80
                          ? (f.description || '').slice(0, 80) + '…'
                          : f.description || 'N/A')}
                      </td>
                      <td className="arrow-cell">&rarr;</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}


        {selectedVulnId && (
          <VulnerabilityModal vulnId={selectedVulnId} onClose={() => setSelectedVulnId(null)} />
        )}
        {selectedVulnData && (
          <VulnerabilityModal vulnData={selectedVulnData} onClose={() => setSelectedVulnData(null)} />
        )}
      </div>
    )
  }

  // ════════ LIST VIEW ════════
  return (
    <div className="repos-page">
      <div className="repos-header">
        <div>
          <h1 className="repos-title">Connected Repositories</h1>
          <p className="repos-subtitle">Manage and monitor your connected repositories</p>
        </div>
        <div className="repos-header-actions">
          <RefreshIndicator loading={loading} />
          {isAdminOrDev && (
            <>
              <button className="repos-connect-btn" onClick={() => { setShowConnectForm(!showConnectForm); setShowAddForm(false); setShowCustomScan(false) }}>
                <LinkIcon /> Connect GitHub
              </button>
              <button className="repos-connect-btn repos-add-btn-alt" onClick={() => { setShowAddForm(!showAddForm); setShowConnectForm(false); setShowCustomScan(false) }}>
                + Add Repository
              </button>
              <button className="repos-connect-btn repos-scan-btn-alt" onClick={() => { setShowCustomScan(!showCustomScan); setShowAddForm(false); setShowConnectForm(false) }}>
                <ScanIcon /> Custom Scan
              </button>
            </>
          )}
        </div>
      </div>

      {error && <div className="error-banner">{error}</div>}

      {/* GitHub Connect Form */}
      {showConnectForm && (
        <div className="repos-add-form-wrap">
          <form onSubmit={handleGitHubConnect} className="repos-add-form">
            <h4 style={{ margin: '0 0 12px', color: 'var(--text-primary)' }}>Connect GitHub Account</h4>
            <p style={{ margin: '0 0 16px', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
              Enter your GitHub Personal Access Token to discover and register all your repositories automatically.
            </p>
            <label>
              <span>GitHub Token (PAT)</span>
              <input
                type="password"
                placeholder="ghp_xxxxxxxxxxxx"
                value={githubPat}
                onChange={e => setGithubPat(e.target.value)}
                disabled={connecting}
                autoComplete="off"
              />
            </label>
            <div className="repos-add-actions">
              <button type="submit" className="repos-add-btn" disabled={connecting || !githubPat.trim()}>
                {connecting ? 'Connecting...' : 'Connect'}
              </button>
              <button type="button" className="repos-cancel-btn" onClick={() => setShowConnectForm(false)}>Cancel</button>
            </div>
            {connectResult && (
              <div className="connect-result">
                <p style={{ color: '#48bb78', margin: '12px 0 4px' }}>
                  Connected! Discovered {connectResult.total_discovered} repos,
                  registered {connectResult.registered} new.
                </p>
              </div>
            )}
          </form>
        </div>
      )}

      {/* Add Repo Form */}
      {showAddForm && (
        <div className="repos-add-form-wrap">
          <form onSubmit={handleAddRepo} className="repos-add-form">
            <label>
              <span>Repository Name (owner/repo)</span>
              <input
                type="text"
                placeholder="e.g. octocat/hello-world"
                value={newRepoUrl}
                onChange={e => setNewRepoUrl(e.target.value)}
                disabled={adding}
              />
            </label>
            <div className="repos-add-actions">
              <button type="submit" className="repos-add-btn" disabled={adding || !newRepoUrl.trim()}>
                {adding ? 'Adding...' : 'Add'}
              </button>
              <button type="button" className="repos-cancel-btn" onClick={() => setShowAddForm(false)}>Cancel</button>
            </div>
          </form>
        </div>
      )}

      {/* Custom Scan Form + Progress */}
      {showCustomScan && (
        <div className="repos-add-form-wrap">
          <form onSubmit={handleCustomScan} className="repos-add-form">
            <h4 style={{ margin: '0 0 12px', color: 'var(--text-primary)' }}>Custom Scan</h4>
            <p style={{ margin: '0 0 16px', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
              Run a one-off security scan on any GitHub repository. Results will appear below.
            </p>
            <label>
              <span>Repository URL</span>
              <input
                type="text"
                placeholder="https://github.com/owner/repo"
                value={customScanUrl}
                onChange={e => setCustomScanUrl(e.target.value)}
                disabled={scanning}
              />
            </label>
            <label>
              <span>Branch <small style={{ opacity: 0.5 }}>(optional)</small></span>
              <input
                type="text"
                placeholder="main"
                value={customScanBranch}
                onChange={e => setCustomScanBranch(e.target.value)}
                disabled={scanning}
              />
            </label>
            <ScannerPipelineSelector
              selectedComponents={customScanComponents}
              onChange={setCustomScanComponents}
              disabled={scanning}
            />
            <label>
              <span>GitHub Token <small style={{ opacity: 0.5 }}>(private repos)</small></span>
              <input
                type="password"
                placeholder="ghp_xxxxxxxxxxxx"
                value={customScanToken}
                onChange={e => setCustomScanToken(e.target.value)}
                disabled={scanning}
                autoComplete="off"
              />
            </label>
            <div className="repos-add-actions">
              <button type="submit" className="repos-add-btn" disabled={scanning || !customScanUrl.trim() || customScanComponents.length === 0}>
                {scanning ? 'Scanning...' : 'Start Scan'}
              </button>
              <button type="button" className="repos-cancel-btn" onClick={() => setShowCustomScan(false)} disabled={scanning}>Cancel</button>
            </div>

            {/* Progress Bar */}
            {scanning && (
              <div className="scan-progress-wrap">
                <div className="scan-progress-bar">
                  <div className="scan-progress-fill" style={{ width: `${scanProgress}%` }} />
                </div>
                <div className="scan-progress-info">
                  <span className="scan-progress-phase">{scanPhase}</span>
                  <span className="scan-progress-pct">{Math.round(scanProgress)}%</span>
                </div>
              </div>
            )}
          </form>
        </div>
      )}

      {loading ? (
        <div className="repos-loading"><div className="spinner" /><p>Loading repositories...</p></div>
      ) : repos.length === 0 ? (
        <div className="repos-empty">
          <span className="repos-empty-icon"><PackageIcon /></span>
          <h3>No repositories connected</h3>
          <p>Connect your GitHub account or add a repository to start scanning</p>
        </div>
      ) : (
        <>
          {/* ── Filter / Sort Toolbar ── */}
          <div className="repos-toolbar">
            <div className="repos-toolbar-left">
              <div className="repos-search-wrap">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" style={{position:'absolute',left:10,top:'50%',transform:'translateY(-50%)',opacity:0.45,pointerEvents:'none'}}><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
                <input className="repos-search-input" type="text" placeholder="Search repositories…"
                  value={repoSearch} onChange={e => setRepoSearch(e.target.value)} />
              </div>
              <select className="repos-filter-select" value={repoPlatform} onChange={e => setRepoPlatform(e.target.value)}>
                <option value="all">All Platforms</option>
                <option value="github">GitHub</option>
                <option value="local">Local</option>
              </select>
            </div>
            <div className="repos-toolbar-right">
              <span className="repos-result-count">{filteredRepos.length} of {repos.length} repos</span>
              <div className="repos-sort-group">
                <span className="repos-sort-label">Sort by</span>
                {[
                  { field: 'last_scan', label: 'Last Scan' },
                  { field: 'name', label: 'Name' },
                  { field: 'finding_count', label: 'Findings' },
                  { field: 'scan_count', label: 'Scans' },
                ].map(({ field, label }) => (
                  <button key={field}
                    className={`repos-sort-btn${repoSortField === field ? ' active' : ''}`}
                    onClick={() => toggleRepoSort(field)}>
                    {label}{repoSortField === field ? (repoSortDir === 'asc' ? ' ↑' : ' ↓') : ''}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {filteredRepos.length === 0 ? (
            <div className="repos-empty" style={{marginTop:32}}>
              <h3>No repositories match your filters</h3>
              <p>Try a different search term or clear filters</p>
              <button className="repos-cancel-btn" style={{marginTop:12}} onClick={() => { setRepoSearch(''); setRepoPlatform('all') }}>Clear Filters</button>
            </div>
          ) : (
            <div className="repos-grid">
              {filteredRepos.map(repo => {
                const repoName = repo.name || 'Unknown'
                const [owner, shortName] = repoName.includes('/') ? repoName.split('/', 2) : ['', repoName]
                const totalFindings = repo.finding_count ?? 0
                const riskLevel = totalFindings === 0 ? 'clean' : totalFindings < 5 ? 'low' : totalFindings < 20 ? 'medium' : 'high'
                const riskColors = { clean: '#48bb78', low: '#ecc94b', medium: '#ed8936', high: '#fc8181' }
                const platform = (repo.platform || 'github').toLowerCase()
                return (
                  <div key={repo.id} className="repo-card" onClick={() => handleRepoClick(repo)} style={{ cursor: 'pointer' }}>
                    <div className="repo-card-header">
                      <div className="repo-card-icon"><RepoIcon /></div>
                      <div style={{flex:1,minWidth:0}}>
                        {owner && <span className="repo-card-owner">{owner} /</span>}
                        <h3 className="repo-card-name">{shortName}</h3>
                      </div>
                      <span className={`repo-platform-badge repo-platform-${platform}`}>{platform === 'github' ? 'GitHub' : platform}</span>
                    </div>
                    <div className="repo-card-meta">
                      <div className="repo-meta-item">
                        <span className="repo-meta-label">Last Scan</span>
                        <span className="repo-meta-value">{formatDate(repo.last_scan)}</span>
                      </div>
                      <div className="repo-meta-item">
                        <span className="repo-meta-label">Scans</span>
                        <span className="repo-meta-value">{repo.scan_count ?? 0}</span>
                      </div>
                    </div>
                    <div className="repo-card-footer">
                      <div className="repo-risk-row">
                        <span className="repo-meta-label">Findings</span>
                        <span className="repo-risk-pill" style={{background: riskColors[riskLevel] + '22', color: riskColors[riskLevel], border: `1px solid ${riskColors[riskLevel]}44`}}>
                          {totalFindings === 0 ? '✓ Clean' : `${totalFindings} issue${totalFindings !== 1 ? 's' : ''}`}
                        </span>
                      </div>
                      <label className="repo-autoscan" onClick={e => e.stopPropagation()}>
                        <input type="checkbox" defaultChecked={repo.active !== false} />
                        <span>Auto-Scan</span>
                      </label>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </>
      )}
    </div>
  )
}

// ═══════════════════════════════════════════════════════════
// Scan Queue Panel — live queue visibility + admin controls
// ═══════════════════════════════════════════════════════════
export function ScanQueuePanel({ authToken, isAdmin, repos = [] }) {
  const [qStatus, setQStatus]     = useState(null)
  const [history, setHistory]     = useState([])
  const [loading, setLoading]     = useState(true)
  const [tab, setTab]             = useState('live')
  const [msg, setMsg]             = useState(null)
  const [enqueuing, setEnqueuing] = useState(null)   // repo_id being enqueued
  const [resetting, setResetting] = useState(false)  // reset-stuck in flight

  const flash = (type, text) => { setMsg({ type, text }); setTimeout(() => setMsg(null), 6000) }

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [s, h] = await Promise.all([
        getScanQueueStatus(authToken),
        getScanQueueHistory(authToken, null, 50),
      ])
      setQStatus(s)
      setHistory(h)
    } catch (e) { flash('err', e.message) }
    finally { setLoading(false) }
  }, [authToken])

  useEffect(() => { load() }, [load])

  // Auto-refresh every 10s while panel is mounted
  useEffect(() => {
    const id = setInterval(load, 10000)
    return () => clearInterval(id)
  }, [load])

  const handleEnqueue = async (repoId) => {
    setEnqueuing(repoId)
    try {
      await forceEnqueueRepo(authToken, repoId)
      flash('ok', '⚡ Repo queued for immediate scan — it will appear below')
      setTab('live')
      load()
    }
    catch (e) { flash('err', e.message) }
    finally { setEnqueuing(null) }
  }

  const handleCancel = async (entryId) => {
    try { await cancelQueueEntry(authToken, entryId); flash('ok', 'Queue entry cancelled'); load() }
    catch (e) { flash('err', e.message) }
  }

  // Reset any RUNNING entries left over from a crashed/restarted server process.
  const handleResetStuck = async () => {
    setResetting(true)
    try {
      const res = await resetStuckQueueEntries(authToken)
      if (res.reset_count === 0) {
        flash('ok', 'No stuck entries found — queue is healthy ✅')
      } else {
        flash('ok', `♻ Reset ${res.reset_count} stuck RUNNING → PENDING. Scans will retry shortly.`)
      }
      load()
    } catch (e) { flash('err', e.message) }
    finally { setResetting(false) }
  }

  const counts   = qStatus?.counts   || {}
  const entries  = qStatus?.entries  || []
  const upcoming = qStatus?.upcoming || []

  // Split entries by live vs done
  const liveEntries = entries.filter(e => e.status === 'PENDING' || e.status === 'RUNNING')
  const recentEntries = entries.filter(e => e.status !== 'PENDING' && e.status !== 'RUNNING')

  const STATUS_COLOR = {
    PENDING: '#fbbf24', RUNNING: '#60a5fa', DONE: '#34d399',
    FAILED: '#f87171', SKIPPED: '#94a3b8', UPCOMING: '#818cf8',
  }

  const fmtDur = (s) => {
    if (!s) return '—'
    if (s < 60) return `${s.toFixed(0)}s`
    return `${(s / 60).toFixed(1)}m`
  }

  const fmtTs = (iso) => {
    if (!iso) return '—'
    const d = new Date(iso)
    const now = new Date()
    const diff = Math.floor((now - d) / 1000)
    if (diff < 60) return `${diff}s ago`
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`
    return d.toLocaleDateString()
  }

  const fmtCountdown = (due_in_s) => {
    if (due_in_s <= 0) return 'NOW'
    if (due_in_s < 60) return `${due_in_s}s`
    if (due_in_s < 3600) return `${Math.floor(due_in_s / 60)}m`
    const h = Math.floor(due_in_s / 3600)
    const m = Math.floor((due_in_s % 3600) / 60)
    return m > 0 ? `${h}h ${m}m` : `${h}h`
  }

  return (
    <div className="sqp-root">
      {/* Header */}
      <div className="sqp-header">
        <div>
          <h3 className="sqp-title">⏱ Scan Queue</h3>
          <p className="sqp-subtitle">
            FIFO scheduler · 8-hour interval · commit-hash dedup
            {qStatus?.total_repos != null && ` · ${qStatus.total_repos} repos connected`}
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          {isAdmin && (
            <button
              className="sqp-btn sqp-btn-cancel"
              style={{ padding: '6px 12px', fontSize: '0.8rem' }}
              onClick={handleResetStuck}
              disabled={resetting}
              title="Reset any RUNNING entries stuck from a server restart back to PENDING so they get retried"
            >
              {resetting ? '…' : '♻ Reset Stuck'}
            </button>
          )}
          <button className="air-refresh-btn" onClick={load} disabled={loading} title="Refresh">
            {loading ? <span className="air-spin" /> : '↻'}
          </button>
        </div>
      </div>

      {msg && <div className={`air-flash air-flash-${msg.type}`}>{msg.text}</div>}

      {/* Status pills */}
      <div className="sqp-counts">
        {Object.entries(STATUS_COLOR).filter(([s]) => s !== 'UPCOMING').map(([s, color]) => (
          <div key={s} className="sqp-count-pill" style={{ borderColor: color }}>
            <span className="sqp-count-num" style={{ color }}>{loading ? '…' : (counts[s] ?? 0)}</span>
            <span className="sqp-count-lbl">{s}</span>
          </div>
        ))}
        <div className="sqp-count-pill" style={{ borderColor: STATUS_COLOR.UPCOMING }}>
          <span className="sqp-count-num" style={{ color: STATUS_COLOR.UPCOMING }}>
            {loading ? '…' : upcoming.length}
          </span>
          <span className="sqp-count-lbl">UPCOMING</span>
        </div>
      </div>

      {/* Tabs */}
      <div className="sqp-tabs">
        {[
          { id: 'live',    label: `🔴 Live Queue (${liveEntries.length + upcoming.length})` },
          { id: 'history', label: `📜 History (${history.length})` },
          { id: 'repos',   label: `📦 Repos (${repos.length || qStatus?.total_repos || 0})` },
        ].map(t => (
          <button key={t.id} className={`sqp-tab${tab === t.id ? ' active' : ''}`} onClick={() => setTab(t.id)}>
            {t.label}
          </button>
        ))}
      </div>

      {/* ── Live Queue tab: active entries + upcoming schedule ── */}
      {tab === 'live' && (
        <div className="sqp-table-wrap">
          {loading ? (
            <div className="sqp-empty"><span className="air-spin" style={{display:'inline-block',width:22,height:22}} /> Loading queue…</div>
          ) : (liveEntries.length === 0 && upcoming.length === 0) ? (
            <div className="sqp-empty-state">
              <span style={{fontSize:'2.5rem'}}>✅</span>
              <p><strong>Queue is empty</strong> — no active or pending scans.</p>
              <p style={{fontSize:'0.82rem',color:'var(--text-muted)'}}>
                Go to the <button className="sqp-link-btn" onClick={() => setTab('repos')}>📦 Repos tab</button> and click <strong>⚡ Scan Now</strong> to trigger an immediate scan.
              </p>
            </div>
          ) : (
            <table className="sqp-table">
              <thead><tr>
                <th>Repository</th><th>Status</th><th>Enqueued / Due</th>
                <th>Started</th><th>Commit</th><th>By</th>
                {isAdmin && <th>Action</th>}
              </tr></thead>
              <tbody>
                {/* Active PENDING/RUNNING entries first */}
                {liveEntries.map(e => {
                  const inBackoff = e.next_retry_at && new Date(e.next_retry_at) > new Date()
                  const backoffSec = inBackoff ? Math.ceil((new Date(e.next_retry_at) - Date.now()) / 1000) : 0
                  return (
                    <tr key={`entry-${e.id}`} className="sqp-row-active">
                      <td><span className="sqp-repo-name">{e.repo_name}</span></td>
                      <td>
                        <span className="sqp-status-badge sqp-status-pulse"
                          style={{ background: STATUS_COLOR[e.status] + '22', color: STATUS_COLOR[e.status] }}>
                          {e.status === 'RUNNING' ? '⟳ ' : ''}{e.status}
                          {inBackoff && <span style={{fontSize:'0.7rem',marginLeft:4,opacity:0.75}}>(retry in {fmtCountdown(backoffSec)})</span>}
                          {e.retry_count > 0 && <span style={{fontSize:'0.7rem',marginLeft:4,opacity:0.7}}>attempt {e.retry_count+1}</span>}
                        </span>
                      </td>
                      <td className="sqp-ts">{fmtTs(e.enqueued_at)}</td>
                      <td className="sqp-ts">{fmtTs(e.started_at)}</td>
                      <td><code className="sqp-sha">{e.commit_hash ? e.commit_hash.slice(0, 8) : '—'}</code></td>
                      <td className="sqp-by">{e.triggered_by || '—'}</td>
                      {isAdmin && (
                        <td>
                          {e.status === 'PENDING' && (
                            <button className="sqp-btn sqp-btn-cancel" onClick={() => handleCancel(e.id)}>✕ Cancel</button>
                          )}
                        </td>
                      )}
                    </tr>
                  )
                })}

                {/* Upcoming scheduled repos */}
                {upcoming.map(r => (
                  <tr key={`upcoming-${r.repo_id}`} className="sqp-row-upcoming">
                    <td><span className="sqp-repo-name">{r.repo_name}</span></td>
                    <td>
                      <span className="sqp-status-badge"
                        style={{ background: STATUS_COLOR.UPCOMING + '22', color: STATUS_COLOR.UPCOMING }}>
                        {r.overdue ? '⚠ OVERDUE' : '⏳ SCHEDULED'}
                      </span>
                    </td>
                    <td>
                      {r.overdue
                        ? <span style={{color:'#fbbf24',fontWeight:600}}>Due now</span>
                        : <span className="sqp-countdown">in {fmtCountdown(r.due_in_s)}</span>
                      }
                    </td>
                    <td className="sqp-ts">—</td>
                    <td>—</td>
                    <td className="sqp-by">
                      {r.last_scan ? fmtTs(r.last_scan) + ' last' : 'never scanned'}
                    </td>
                    {isAdmin && (
                      <td>
                        {r.has_github ? (
                          <button
                            className="sqp-btn sqp-btn-enqueue"
                            onClick={() => handleEnqueue(r.repo_id)}
                            disabled={enqueuing === r.repo_id}
                          >
                            {enqueuing === r.repo_id ? '…' : '⚡ Now'}
                          </button>
                        ) : (
                          <span className="sqp-no-github" title="Only GitHub repos can be auto-scanned">No GitHub URL</span>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          {/* Recent completed entries (collapsed at bottom of live tab) */}
          {recentEntries.length > 0 && (
            <details className="sqp-recent-details">
              <summary className="sqp-recent-summary">📋 {recentEntries.length} recent completed entries</summary>
              <table className="sqp-table">
                <thead><tr>
                  <th>Repo</th><th>Status</th><th>Finished</th><th>Duration</th><th>Commit</th>
                </tr></thead>
                <tbody>
                  {recentEntries.slice(0, 10).map(e => (
                    <tr key={`recent-${e.id}`}>
                      <td><span className="sqp-repo-name">{e.repo_name}</span></td>
                      <td>
                        <span className="sqp-status-badge" style={{ background: STATUS_COLOR[e.status] + '22', color: STATUS_COLOR[e.status] }}>
                          {e.status}
                        </span>
                      </td>
                      <td className="sqp-ts">{fmtTs(e.finished_at)}</td>
                      <td className="sqp-dur">{fmtDur(e.scan_duration_s)}</td>
                      <td><code className="sqp-sha">{e.commit_hash ? e.commit_hash.slice(0, 8) : '—'}</code></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </details>
          )}
        </div>
      )}

      {/* ── History tab ── */}
      {tab === 'history' && (
        <div className="sqp-table-wrap">
          {loading ? (
            <div className="sqp-empty"><span className="air-spin" style={{display:'inline-block',width:22,height:22}} /> Loading history…</div>
          ) : history.length === 0 ? (
            <div className="sqp-empty-state">
              <span style={{fontSize:'2.5rem'}}>📜</span>
              <p><strong>No completed scans yet.</strong></p>
              <p style={{fontSize:'0.82rem',color:'var(--text-muted)'}}>
                Scan history appears here after the first scan completes.
                Go to the <button className="sqp-link-btn" onClick={() => setTab('repos')}>📦 Repos tab</button> to trigger one.
              </p>
            </div>
          ) : (
            <table className="sqp-table">
              <thead><tr>
                <th>Repo</th><th>Status</th><th>Finished</th>
                <th>Duration</th><th>Commit</th><th>Retries</th><th>Triggered By</th>
              </tr></thead>
              <tbody>
                {history.map(e => (
                  <tr key={e.id}>
                    <td><span className="sqp-repo-name">{e.repo_name}</span></td>
                    <td>
                      <span className="sqp-status-badge" style={{ background: STATUS_COLOR[e.status] + '22', color: STATUS_COLOR[e.status] }}>
                        {e.status}
                      </span>
                    </td>
                    <td className="sqp-ts">{fmtTs(e.finished_at)}</td>
                    <td className="sqp-dur">{fmtDur(e.scan_duration_s)}</td>
                    <td><code className="sqp-sha">{e.commit_hash ? e.commit_hash.slice(0, 8) : '—'}</code></td>
                    <td>{e.retry_count ?? 0}/{e.max_retries ?? 3}</td>
                    <td className="sqp-by">{e.triggered_by || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* ── Repos tab — force-enqueue any repo ── */}
      {tab === 'repos' && (
        <div className="sqp-table-wrap">
          {repos.length === 0 && !qStatus?.total_repos ? (
            <div className="sqp-empty-state">
              <span style={{fontSize:'2.5rem'}}>📦</span>
              <p><strong>No repositories connected.</strong></p>
              <p style={{fontSize:'0.82rem',color:'var(--text-muted)'}}>Connect your GitHub account from the Integrations tab to start scanning.</p>
            </div>
          ) : (
            <table className="sqp-table">
              <thead><tr>
                <th>Repository</th><th>Last Scan</th><th>Next Scan In</th>
                {isAdmin && <th>Action</th>}
              </tr></thead>
              <tbody>
                {(repos.length > 0 ? repos : upcoming.map(u => ({
                  id: u.repo_id, name: u.repo_name, last_scan: u.last_scan
                }))).map(r => {
                  const up = upcoming.find(u => u.repo_id === r.id)
                  return (
                    <tr key={r.id}>
                      <td><span className="sqp-repo-name">{r.name}</span></td>
                      <td className="sqp-ts">{r.last_scan ? fmtTs(r.last_scan) : <span style={{color:'#f87171'}}>Never scanned</span>}</td>
                      <td>
                        {up ? (
                          up.overdue
                            ? <span style={{color:'#fbbf24',fontWeight:600}}>⚠ Overdue</span>
                            : <span className="sqp-countdown">{fmtCountdown(up.due_in_s)}</span>
                        ) : <span style={{color:'#34d399'}}>Queued ✓</span>}
                      </td>
                      {isAdmin && (
                        <td>
                          <button
                            className="sqp-btn sqp-btn-enqueue"
                            onClick={() => handleEnqueue(r.id)}
                            disabled={enqueuing === r.id}
                          >
                            {enqueuing === r.id ? '…' : '⚡ Scan Now'}
                          </button>
                        </td>
                      )}
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  )
}


