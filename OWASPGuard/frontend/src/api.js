/**
 * Resolve API base URL - works when served from same origin or Vite dev with proxy.
 * VITE_API_BASE can be set in .env (e.g. http://localhost:8000/api) for dev.
 */
function getApiBase() {
  if (typeof import.meta !== 'undefined' && import.meta.env?.VITE_API_BASE) {
    return import.meta.env.VITE_API_BASE.replace(/\/$/, '')
  }
  return `${window.location.origin}/api`
}

const runScan = async (apiBase, options, authToken) => {
  const base = apiBase || getApiBase()
  const { mode, projectPath, repoUrl, branch, githubToken, scanAllBranches, languages, maxWorkers, useOnlineCve } = options

  const payload = {
    languages: languages || ['python', 'javascript'],
    max_workers: maxWorkers ?? 4,
    use_online_cve: useOnlineCve !== false,
  }

  let url = `${base}/scan`
  if (mode === 'github' && repoUrl) {
    url = `${base}/scan/github`
    payload.repo_url = repoUrl.trim()
    if (branch) payload.branch = branch.trim()
    if (scanAllBranches) payload.scan_all_branches = true
    // Forward token if provided (never required — public repos work without it)
    if (githubToken && githubToken.trim()) payload.github_token = githubToken.trim()
  } else if (projectPath) {
    payload.project_path = projectPath.trim()
  } else {
    throw new Error(mode === 'github' ? 'Enter a GitHub repository URL' : 'Enter a project path')
  }

  const headers = { 'Content-Type': 'application/json' }
  // Pass auth token if available
  const token = authToken || localStorage.getItem('owaspguard_token')
  if (token) headers['Authorization'] = `Bearer ${token}`

  const res = await fetch(url, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
  })

  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    const msg = typeof data.detail === 'string' ? data.detail : data.message || `Scan failed (${res.status})`
    throw new Error(msg)
  }
  return data
}

const downloadPdfReport = async ({ findings, stats, categorized }) => {
  const base = getApiBase()

  if (!Array.isArray(findings) || findings.length === 0) {
    throw new Error('No findings available to export')
  }

  const payload = {
    results: {
      findings,
      stats: stats || {},
      categorized: categorized || {},
    },
  }

  const res = await fetch(`${base}/report/pdf`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  })

  if (!res.ok) {
    throw new Error(`Failed to generate PDF report (${res.status})`)
  }

  const blob = await res.blob()
  const url = window.URL.createObjectURL(blob)

  try {
    const a = document.createElement('a')
    a.href = url
    a.download = 'owaspguard_report.pdf'
    document.body.appendChild(a)
    a.click()
    a.remove()
  } finally {
    window.URL.revokeObjectURL(url)
  }
}

/**
 * Connect a GitHub account — discovers and registers all repos.
 */
const connectGitHub = async (authToken, githubPat, includePrivate = true) => {
  const base = getApiBase()
  const res = await fetch(`${base}/github/connect`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${authToken}`,
    },
    body: JSON.stringify({ github_token: githubPat, include_private: includePrivate }),
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    throw new Error(data.detail || `GitHub connection failed (${res.status})`)
  }
  return data
}

/**
 * Preview repos available with a GitHub token.
 */
const previewGitHubRepos = async (authToken, githubPat) => {
  const base = getApiBase()
  const res = await fetch(`${base}/github/repos?token=${encodeURIComponent(githubPat)}`, {
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    throw new Error(data.detail || `Failed to list repos (${res.status})`)
  }
  return data
}

/**
 * Run exploitability analysis on a vulnerability.
 */
const runExploitAnalysis = async (authToken, vulnId) => {
  const base = getApiBase()
  const res = await fetch(`${base}/vulnerabilities/${vulnId}/exploit-analysis`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    throw new Error(data.detail || `Exploit analysis failed (${res.status})`)
  }
  return data
}

/**
 * Get existing exploit analysis for a vulnerability.
 */
const getExploitAnalysis = async (authToken, vulnId) => {
  const base = getApiBase()
  const res = await fetch(`${base}/vulnerabilities/${vulnId}/exploit-analysis`, {
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    throw new Error(data.detail || `Failed to get analysis (${res.status})`)
  }
  return data
}

export { runScan, getApiBase, downloadPdfReport, connectGitHub, previewGitHubRepos, runExploitAnalysis, getExploitAnalysis }
