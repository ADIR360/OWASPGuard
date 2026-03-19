import { useState } from 'react'
import { VulnerabilityModal } from './VulnerabilityModal'

const severityClass = (sev) => {
  const s = (sev || '').toUpperCase()
  return `severity-${s.toLowerCase()}`
}

export function ViolationsPanel({ findings, onScan, loading }) {
  const [selectedVulnId, setSelectedVulnId] = useState(null)
  const [selectedVulnData, setSelectedVulnData] = useState(null)

  const handleRowClick = (finding) => {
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
  }

  return (
    <section className="violations-panel">
      <header>
        <h2>Violations</h2>
        <div className="violations-header-right">
          <span className="caption">
            {findings.length === 0
              ? 'No data. Run a scan to see results.'
              : `${findings.length} violation${findings.length === 1 ? '' : 's'} shown`}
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
            {findings.map((f, i) => (
              <tr
                key={f.id || i}
                className="clickable-row"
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
                  {((f.description || '').length > 80
                    ? (f.description || '').slice(0, 80) + '…'
                    : f.description || 'N/A')}
                </td>
                <td className="arrow-cell">→</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Vulnerability Detail Modal — fetch from API if we have an ID */}
      {selectedVulnId && (
        <VulnerabilityModal
          vulnId={selectedVulnId}
          onClose={handleClose}
        />
      )}

      {/* Vulnerability Detail Modal — show inline data for scan results */}
      {selectedVulnData && (
        <VulnerabilityModal
          vulnData={selectedVulnData}
          onClose={handleClose}
        />
      )}
    </section>
  )
}
