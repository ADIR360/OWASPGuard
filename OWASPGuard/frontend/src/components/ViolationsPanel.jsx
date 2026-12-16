import { useState } from 'react'
import { VulnerabilityModal } from './VulnerabilityModal'

const severityClass = (sev) => {
  const s = (sev || '').toUpperCase()
  return `severity-${s.toLowerCase()}`
}

export function ViolationsPanel({ findings, onScan, loading }) {
  const [selectedVulnId, setSelectedVulnId] = useState(null)
  const [selectedVulnData, setSelectedVulnData] = useState(null)
  const [selectedFinding, setSelectedFinding] = useState(null)

  const handleRowClick = (finding) => {
    setSelectedFinding(finding)
    if (finding.id) {
      // DB vulnerability — fetch full details via API
      setSelectedVulnId(finding.id)
      setSelectedVulnData(null)
    } else {
      // Scan result — show inline data directly (no API call)
      setSelectedVulnId(null)
      setSelectedVulnData(finding)
    }
  }

  const handleClose = () => {
    setSelectedVulnId(null)
    setSelectedVulnData(null)
    setSelectedFinding(null)
  }

  // Compute display counts
  const uniqueCount = findings.length
  const totalRaw = findings.reduce((sum, f) => sum + 1 + (f.duplicate_count || 0), 0)
  const hasDuplicates = totalRaw > uniqueCount

  // Determine initial tab for modal
  const getInitialTab = () => {
    if (selectedFinding && (selectedFinding.duplicate_count || 0) > 0) return 'related'
    return 'overview'
  }

  return (
    <section className="violations-panel">
      <header>
        <h2>Violations</h2>
        <div className="violations-header-right">
          <span className="caption">
            {uniqueCount === 0
              ? 'No data. Run a scan to see results.'
              : hasDuplicates
                ? (
                  <>
                    <span style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{uniqueCount}</span>
                    {' unique violation'}{uniqueCount === 1 ? '' : 's'}
                    {' '}
                    <span style={{ color: '#64748b', fontSize: '0.8rem' }}>
                      ({totalRaw} total — duplicates grouped in{' '}
                      <span style={{ color: '#f59e0b', fontWeight: 500 }}>Related Violations</span> tab)
                    </span>
                  </>
                )
                : `${uniqueCount} violation${uniqueCount === 1 ? '' : 's'}`}
          </span>
          {onScan && (
            <button
              className="scan-run-button sm"
              onClick={() => onScan({ mode: 'github', repoUrl: '', languages: ['python', 'javascript'], maxWorkers: 4, useOnlineCve: true })}
              disabled={loading}
            >
              Run Scan
            </button>
          )}
        </div>
      </header>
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
            {findings.map((f, i) => {
              const dupCount = f.duplicate_count || 0
              return (
                <tr
                  key={f.id || i}
                  className={`clickable-row${dupCount > 0 ? ' has-duplicates' : ''}`}
                  onClick={() => handleRowClick(f)}
                >
                  <td>
                    <span className={`badge ${severityClass(f.severity)}`}>
                      {(f.severity || 'N/A').toUpperCase()}
                    </span>
                  </td>
                  <td>{f.owasp_category || 'N/A'}</td>
                  <td className="file-cell">
                    {(f.file_path || '').split(/[/\\]/).pop() || 'N/A'}
                  </td>
                  <td>{f.line_number ?? 'N/A'}</td>
                  <td className="desc-cell">
                    <span>
                      {((f.description || '').length > 80
                        ? (f.description || '').slice(0, 80) + '…'
                        : f.description || 'N/A')}
                    </span>
                    {dupCount > 0 && (
                      <span
                        className="dup-badge"
                        title={`${dupCount} identical occurrence${dupCount === 1 ? '' : 's'} grouped here — click to view all in the Related Violations tab`}
                      >
                        +{dupCount} grouped
                      </span>
                    )}
                  </td>
                  <td className="arrow-cell">→</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>

      {/* Vulnerability Detail Modal — fetch from API if we have an ID */}
      {selectedVulnId && (
        <VulnerabilityModal
          vulnId={selectedVulnId}
          initialTab={getInitialTab()}
          onClose={handleClose}
        />
      )}

      {/* Vulnerability Detail Modal — show inline data for scan results */}
      {selectedVulnData && (
        <VulnerabilityModal
          vulnData={selectedVulnData}
          initialTab={getInitialTab()}
          onClose={handleClose}
        />
      )}
    </section>
  )
}
