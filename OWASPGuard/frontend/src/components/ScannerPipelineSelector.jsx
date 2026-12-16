export const SCANNER_PIPELINES = [
  { id: 'sast', label: 'SAST' },
  { id: 'sca', label: 'SCA' },
  { id: 'secrets', label: 'Secrets & config' },
  { id: 'cicd', label: 'CI/CD' },
  { id: 'iac', label: 'IaC' },
  { id: 'gnn', label: 'GNN' },
]

export function ScannerPipelineSelector({ selectedComponents, onChange, disabled }) {
  const selected = new Set(selectedComponents)

  const toggleComponent = (component, checked) => {
    const next = new Set(selectedComponents)
    if (checked) next.add(component)
    else next.delete(component)
    onChange(SCANNER_PIPELINES
      .filter(({ id }) => next.has(id))
      .map(({ id }) => id))
  }

  return (
    <fieldset className="scan-pipeline-selector" disabled={disabled}>
      <legend>Scanner pipelines</legend>
      <div className="scan-pipeline-options">
        {SCANNER_PIPELINES.map(({ id, label }) => (
          <label className="scan-pipeline-option" key={id}>
            <input
              type="checkbox"
              checked={selected.has(id)}
              onChange={(event) => toggleComponent(id, event.target.checked)}
            />
            {label}
          </label>
        ))}
      </div>
    </fieldset>
  )
}
