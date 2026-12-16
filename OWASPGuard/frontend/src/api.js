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
  const { mode, projectPath, repoUrl, branch, githubToken, scanAllBranches, languages, maxWorkers, useOnlineCve, components } = options

  const payload = {
    languages: languages || ['python', 'javascript'],
    max_workers: maxWorkers ?? 4,
    use_online_cve: useOnlineCve !== false,
  }
  if (Array.isArray(components) && components.length > 0) {
    payload.components = components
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

/**
 * Deep-context exploitability analysis — streams SSE steps in real-time.
 *
 * @param {string}   authToken  - JWT bearer token
 * @param {number}   vulnId     - Finding ID
 * @param {Function} onStep     - Called with each parsed step object
 * @param {Function} onDone     - Called when the stream ends (no args)
 * @param {Function} onError    - Called with an error message string
 * @returns {{ close: Function }} - Call close() to abort the stream
 */
const streamDeepAnalysis = (authToken, vulnId, onStep, onDone, onError) => {
  const base = getApiBase()
  // EventSource doesn't support custom headers natively — pass token as query param.
  // The backend reads it from the Authorization header; we use fetch + ReadableStream instead.
  const url = `${base}/vulnerabilities/${vulnId}/deep-analyze`

  let aborted = false
  let doneFired = false   // guard: fire onDone exactly once
  const controller = new AbortController()

  const _done = () => {
    if (doneFired) return
    doneFired = true
    onDone && onDone()
  }

  fetch(url, {
    headers: { Authorization: `Bearer ${authToken}` },
    signal: controller.signal,
  })
    .then((res) => {
      if (!res.ok) throw new Error(`Deep analysis failed (${res.status})`)
      const reader = res.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''

      const pump = () => {
        reader.read().then(({ done, value }) => {
          if (aborted || done) {
            _done()
            return
          }
          buffer += decoder.decode(value, { stream: true })
          const lines = buffer.split('\n')
          buffer = lines.pop() // keep incomplete line

          for (const line of lines) {
            const trimmed = line.trim()
            if (!trimmed.startsWith('data:')) continue
            const raw = trimmed.slice(5).trim()
            if (!raw) continue
            try {
              const step = JSON.parse(raw)
              if (step.type === 'done') {
                // Cleanly close the connection and signal completion
                aborted = true
                controller.abort()
                _done()
                return
              }
              onStep && onStep(step)
            } catch { /* ignore parse error */ }
          }
          pump()
        }).catch((err) => {
          if (!aborted) onError && onError(err.message)
        })
      }
      pump()
    })
    .catch((err) => {
      // AbortError is expected when we close the stream ourselves — not a real error
      if (!aborted) onError && onError(err.message)
    })

  return {
    close: () => {
      aborted = true
      controller.abort()
    },
  }
}

/**
 * Get confidence distribution stats for the AI Review panel.
 */
async function getAIReviewStats(authToken) {
  const base = getApiBase()
  const res = await fetch(`${base}/ai-review/stats`, {
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `Stats failed (${res.status})`)
  return data
}

/**
 * Start a deep AI review job.
 * mode: 'full' (all findings) | 'auto_triage' (low-confidence only)
 * threshold: optional confidence cutoff override (default 0.55)
 */
async function startAIReview(authToken, mode = 'full', threshold = null, workers = 4) {
  const base = getApiBase()
  const body = { mode, workers: Math.max(1, Math.min(8, workers)) }
  if (threshold !== null) body.threshold = threshold
  const res = await fetch(`${base}/ai-review/start`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${authToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `AI review failed (${res.status})`)
  return data
}

/**
 * Poll for AI review progress + live per-finding result feed.
 */
async function getAIReviewStatus(authToken) {
  const base = getApiBase()
  const res = await fetch(`${base}/ai-review/status`, {
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `Status failed (${res.status})`)
  return data
}

/**
 * Trigger auto-triage: re-verify only low-confidence findings.
 */
async function triggerAutoTriage(authToken) {
  const base = getApiBase()
  const res = await fetch(`${base}/ai-review/auto-triage`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `Auto-triage failed (${res.status})`)
  return data
}

export { runScan, getApiBase, downloadPdfReport, connectGitHub, previewGitHubRepos, runExploitAnalysis, getExploitAnalysis, streamDeepAnalysis, disconnectGitHub, getGitHubStatus, getAIReviewStats, startAIReview, getAIReviewStatus, triggerAutoTriage, getFPMetrics, getFPPatterns, promoteFPToWhitelist, rejectFPWhitelist, unsuppressFPPattern, getFPRetrainHistory, getScanQueueStatus, getScanQueueHistory, forceEnqueueRepo, cancelQueueEntry, resetStuckQueueEntries, getGNNGraph, getGNNTrainingProgress, triggerGNNTraining }

async function getGNNTrainingProgress(authToken) {
  const base = getApiBase()
  const res = await fetch(`${base}/gnn/training-progress`, {
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `GNN progress fetch failed (${res.status})`)
  return data
}

async function triggerGNNTraining(authToken) {
  const base = getApiBase()
  const res = await fetch(`${base}/gnn/trigger-training`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `GNN trigger failed (${res.status})`)
  return data
}


/**
 * Check GitHub integration status.
 */
async function getGitHubStatus(authToken) {
  const base = getApiBase()
  const res = await fetch(`${base}/github/status`, {
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `Status check failed (${res.status})`)
  return data
}

/**
 * Fully disconnect GitHub — deletes all repos, scans, and findings. No history.
 */
async function disconnectGitHub(authToken) {
  const base = getApiBase()
  const res = await fetch(`${base}/github/disconnect`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `Disconnect failed (${res.status})`)
  return data
}

// ── FP Feedback Loop API ──────────────────────────────────────────────────

async function getFPMetrics(authToken) {
  const base = getApiBase()
  const res = await fetch(`${base}/fp-feedback/metrics`, {
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `FP metrics fetch failed (${res.status})`)
  return data
}

async function getFPPatterns(authToken, { onlyCandidates = false, limit = 50 } = {}) {
  const base = getApiBase()
  const params = new URLSearchParams({ limit, only_candidates: onlyCandidates })
  const res = await fetch(`${base}/fp-feedback/patterns?${params}`, {
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => [])
  if (!res.ok) throw new Error(data.detail || `FP patterns fetch failed (${res.status})`)
  return data
}

async function promoteFPToWhitelist(authToken, fingerprint) {
  const base = getApiBase()
  const res = await fetch(`${base}/fp-feedback/patterns/${fingerprint}/promote`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `Promote failed (${res.status})`)
  return data
}

async function rejectFPWhitelist(authToken, fingerprint) {
  const base = getApiBase()
  const res = await fetch(`${base}/fp-feedback/patterns/${fingerprint}/reject`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `Reject failed (${res.status})`)
  return data
}

async function unsuppressFPPattern(authToken, fingerprint) {
  const base = getApiBase()
  const res = await fetch(`${base}/fp-feedback/patterns/${fingerprint}/unsuppress`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `Unsuppress failed (${res.status})`)
  return data
}

async function getFPRetrainHistory(authToken) {
  const base = getApiBase()
  const res = await fetch(`${base}/fp-feedback/retrain-history`, {
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => [])
  if (!res.ok) throw new Error(data.detail || `Retrain history fetch failed (${res.status})`)
  return data
}

// ── Scan Queue API ────────────────────────────────────────────────────────
async function getScanQueueStatus(authToken) {
  const base = getApiBase()
  const res = await fetch(`${base}/scan-queue/status?_t=${Date.now()}`, {
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `Queue status fetch failed (${res.status})`)
  return data
}

async function getScanQueueHistory(authToken, repoId = null, limit = 50) {
  const base = getApiBase()
  const params = new URLSearchParams({ limit })
  if (repoId) params.set('repo_id', repoId)
  const res = await fetch(`${base}/scan-queue/history?${params}&_t=${Date.now()}`, {
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => [])
  if (!res.ok) throw new Error(data.detail || `Queue history fetch failed (${res.status})`)
  return data
}

async function forceEnqueueRepo(authToken, repoId) {
  const base = getApiBase()
  const res = await fetch(`${base}/scan-queue/repos/${repoId}/enqueue`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `Enqueue failed (${res.status})`)
  return data
}

async function cancelQueueEntry(authToken, entryId) {
  const base = getApiBase()
  const res = await fetch(`${base}/scan-queue/entries/${entryId}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `Cancel failed (${res.status})`)
  return data
}

async function resetStuckQueueEntries(authToken) {
  const base = getApiBase()
  const res = await fetch(`${base}/scan-queue/reset-stuck`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `Reset failed (${res.status})`)
  return data
}

async function getGNNGraph(authToken, vulnId) {
  const base = getApiBase()
  const res = await fetch(`${base}/vulnerabilities/${vulnId}/gnn-graph`, {
    headers: { Authorization: `Bearer ${authToken}` },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `GNN graph failed (${res.status})`)
  return data
}

