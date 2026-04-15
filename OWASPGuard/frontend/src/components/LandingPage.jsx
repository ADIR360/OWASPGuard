import { useNavigate } from 'react-router-dom'
import { useAuth } from './AuthContext'
import { useEffect, useRef, useState } from 'react'

/* ─── 3D Holographic Globe Canvas ─── */
function HolographicGlobe() {
  const canvasRef = useRef(null)

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    let animId
    let time = 0

    const resize = () => {
      const dpr = window.devicePixelRatio || 1
      canvas.width = canvas.offsetWidth * dpr
      canvas.height = canvas.offsetHeight * dpr
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    }
    resize()
    window.addEventListener('resize', resize)

    // Globe parameters
    const globePoints = []
    const globeLines = []
    const redDots = []

    // Generate sphere points (latitude/longitude grid)
    const POINT_COUNT = 200
    for (let i = 0; i < POINT_COUNT; i++) {
      const phi = Math.acos(2 * Math.random() - 1) // latitude
      const theta = Math.random() * Math.PI * 2    // longitude
      globePoints.push({
        phi,
        theta,
        baseAlpha: 0.3 + Math.random() * 0.5,
        size: 1 + Math.random() * 1.5,
      })
    }

    // Generate connections between nearby points
    for (let i = 0; i < globePoints.length; i++) {
      for (let j = i + 1; j < globePoints.length; j++) {
        const a = globePoints[i], b = globePoints[j]
        const dx = Math.sin(a.phi) * Math.cos(a.theta) - Math.sin(b.phi) * Math.cos(b.theta)
        const dy = Math.sin(a.phi) * Math.sin(a.theta) - Math.sin(b.phi) * Math.sin(b.theta)
        const dz = Math.cos(a.phi) - Math.cos(b.phi)
        const dist = Math.sqrt(dx * dx + dy * dy + dz * dz)
        if (dist < 0.45 && Math.random() > 0.6) {
          globeLines.push([i, j])
        }
      }
    }

    // Red accent dots
    for (let i = 0; i < 15; i++) {
      redDots.push({
        phi: Math.acos(2 * Math.random() - 1),
        theta: Math.random() * Math.PI * 2,
        pulse: Math.random() * Math.PI * 2,
        size: 2 + Math.random() * 2,
      })
    }

    // Background particles (small blue dots)
    const bgParticles = Array.from({ length: 80 }, () => ({
      x: Math.random(),
      y: Math.random(),
      vx: (Math.random() - 0.5) * 0.0003,
      vy: (Math.random() - 0.5) * 0.0003,
      r: Math.random() * 1.5 + 0.3,
      alpha: Math.random() * 0.4 + 0.1,
    }))

    function project3D(phi, theta, rotation, cx, cy, radius) {
      const x3 = Math.sin(phi) * Math.cos(theta + rotation)
      const y3 = Math.cos(phi)
      const z3 = Math.sin(phi) * Math.sin(theta + rotation)
      // Only draw front-facing points
      if (z3 < -0.1) return null
      const scale = 1 + z3 * 0.15
      return {
        x: cx + x3 * radius * scale,
        y: cy - y3 * radius * scale,
        z: z3,
        scale,
      }
    }

    function drawShieldOverlay(cx, cy, size, alpha) {
      ctx.save()
      ctx.globalAlpha = alpha

      // Shield path
      ctx.beginPath()
      ctx.moveTo(cx, cy - size)
      ctx.bezierCurveTo(cx + size * 0.65, cy - size * 0.85, cx + size, cy - size * 0.4, cx + size, cy + size * 0.05)
      ctx.bezierCurveTo(cx + size, cy + size * 0.55, cx + size * 0.5, cy + size * 0.9, cx, cy + size * 1.1)
      ctx.bezierCurveTo(cx - size * 0.5, cy + size * 0.9, cx - size, cy + size * 0.55, cx - size, cy + size * 0.05)
      ctx.bezierCurveTo(cx - size, cy - size * 0.4, cx - size * 0.65, cy - size * 0.85, cx, cy - size)
      ctx.closePath()

      // Wireframe glow
      ctx.strokeStyle = 'rgba(49, 180, 255, 0.6)'
      ctx.lineWidth = 2
      ctx.shadowColor = 'rgba(49, 180, 255, 0.8)'
      ctx.shadowBlur = 15
      ctx.stroke()
      ctx.shadowBlur = 0

      // Very faint fill
      ctx.fillStyle = 'rgba(49, 130, 206, 0.04)'
      ctx.fill()

      // Inner lines
      ctx.strokeStyle = 'rgba(49, 180, 255, 0.2)'
      ctx.lineWidth = 1

      ctx.beginPath()
      ctx.moveTo(cx, cy - size * 0.65)
      ctx.lineTo(cx, cy + size * 0.85)
      ctx.stroke()

      ctx.beginPath()
      ctx.moveTo(cx - size * 0.7, cy)
      ctx.lineTo(cx + size * 0.7, cy)
      ctx.stroke()

      // Checkmark
      ctx.beginPath()
      ctx.moveTo(cx - size * 0.25, cy + size * 0.15)
      ctx.lineTo(cx - size * 0.05, cy + size * 0.35)
      ctx.lineTo(cx + size * 0.3, cy - size * 0.15)
      ctx.strokeStyle = 'rgba(72, 220, 140, 0.7)'
      ctx.lineWidth = 2.5
      ctx.lineCap = 'round'
      ctx.lineJoin = 'round'
      ctx.shadowColor = 'rgba(72, 220, 140, 0.5)'
      ctx.shadowBlur = 8
      ctx.stroke()
      ctx.shadowBlur = 0

      ctx.restore()
    }

    function animate() {
      const w = canvas.offsetWidth
      const h = canvas.offsetHeight
      ctx.clearRect(0, 0, w, h)
      time += 0.004

      const rotation = time * 0.6

      // Globe center (right side of canvas)
      const gcx = w * 0.62
      const gcy = h * 0.48
      const globeR = Math.min(w, h) * 0.35

      // ── Background glow ──
      const bgGlow = ctx.createRadialGradient(gcx, gcy, globeR * 0.2, gcx, gcy, globeR * 1.6)
      bgGlow.addColorStop(0, 'rgba(20, 100, 200, 0.12)')
      bgGlow.addColorStop(0.3, 'rgba(30, 80, 180, 0.06)')
      bgGlow.addColorStop(0.7, 'rgba(20, 60, 140, 0.02)')
      bgGlow.addColorStop(1, 'transparent')
      ctx.fillStyle = bgGlow
      ctx.fillRect(0, 0, w, h)

      // ── Background particles ──
      bgParticles.forEach(p => {
        p.x += p.vx
        p.y += p.vy
        if (p.x < 0 || p.x > 1) p.vx *= -1
        if (p.y < 0 || p.y > 1) p.vy *= -1
        ctx.beginPath()
        ctx.arc(p.x * w, p.y * h, p.r, 0, Math.PI * 2)
        ctx.fillStyle = `rgba(100, 160, 230, ${p.alpha * (0.6 + 0.4 * Math.sin(time * 3 + p.x * 10))})`
        ctx.fill()
      })

      // ── Globe glow ring ──
      ctx.save()
      ctx.beginPath()
      ctx.arc(gcx, gcy, globeR * 1.05, 0, Math.PI * 2)
      ctx.strokeStyle = 'rgba(49, 140, 220, 0.08)'
      ctx.lineWidth = 40
      ctx.shadowColor = 'rgba(49, 140, 220, 0.15)'
      ctx.shadowBlur = 60
      ctx.stroke()
      ctx.shadowBlur = 0
      ctx.restore()

      // ── Globe connection lines ──
      globeLines.forEach(([i, j]) => {
        const a = project3D(globePoints[i].phi, globePoints[i].theta, rotation, gcx, gcy, globeR)
        const b = project3D(globePoints[j].phi, globePoints[j].theta, rotation, gcx, gcy, globeR)
        if (!a || !b) return
        const alpha = Math.min(a.z, b.z) * 0.3
        if (alpha < 0.02) return
        ctx.beginPath()
        ctx.moveTo(a.x, a.y)
        ctx.lineTo(b.x, b.y)
        ctx.strokeStyle = `rgba(60, 160, 240, ${alpha})`
        ctx.lineWidth = 0.6
        ctx.stroke()
      })

      // ── Globe points ──
      globePoints.forEach(p => {
        const proj = project3D(p.phi, p.theta, rotation, gcx, gcy, globeR)
        if (!proj) return
        const alpha = proj.z * p.baseAlpha
        if (alpha < 0.03) return
        ctx.beginPath()
        ctx.arc(proj.x, proj.y, p.size * proj.scale, 0, Math.PI * 2)
        ctx.fillStyle = `rgba(80, 170, 255, ${alpha})`
        ctx.fill()
      })

      // ── Red accent dots ──
      redDots.forEach(rd => {
        const proj = project3D(rd.phi, rd.theta, rotation, gcx, gcy, globeR)
        if (!proj) return
        const pulse = 0.5 + 0.5 * Math.sin(time * 4 + rd.pulse)
        const alpha = proj.z * 0.8 * pulse
        if (alpha < 0.05) return

        ctx.save()
        ctx.beginPath()
        ctx.arc(proj.x, proj.y, rd.size * proj.scale, 0, Math.PI * 2)
        ctx.fillStyle = `rgba(230, 70, 70, ${alpha})`
        ctx.shadowColor = 'rgba(230, 70, 70, 0.6)'
        ctx.shadowBlur = 8
        ctx.fill()
        ctx.shadowBlur = 0
        ctx.restore()
      })

      // ── Latitude rings ──
      for (let lat = 1; lat <= 4; lat++) {
        const phi = (lat / 5) * Math.PI
        ctx.beginPath()
        for (let t = 0; t <= 64; t++) {
          const theta = (t / 64) * Math.PI * 2
          const proj = project3D(phi, theta, rotation, gcx, gcy, globeR)
          if (!proj) continue
          t === 0 || !proj ? ctx.moveTo(proj.x, proj.y) : ctx.lineTo(proj.x, proj.y)
        }
        ctx.strokeStyle = 'rgba(60, 140, 220, 0.08)'
        ctx.lineWidth = 0.8
        ctx.stroke()
      }

      // ── Shield overlay ──
      const shieldFloat = Math.sin(time * 2) * 4
      drawShieldOverlay(gcx + globeR * 0.12, gcy + shieldFloat, globeR * 0.35, 0.7 + 0.1 * Math.sin(time * 1.5))

      // ── Scanning sweep line ──
      const sweepAngle = time * 0.8
      ctx.save()
      ctx.translate(gcx, gcy)
      ctx.rotate(sweepAngle)
      const sweepGrad = ctx.createLinearGradient(0, 0, globeR * 1.1, 0)
      sweepGrad.addColorStop(0, 'rgba(49, 180, 255, 0.15)')
      sweepGrad.addColorStop(0.7, 'rgba(49, 180, 255, 0.04)')
      sweepGrad.addColorStop(1, 'transparent')
      ctx.beginPath()
      ctx.moveTo(0, 0)
      ctx.arc(0, 0, globeR * 1.1, -0.05, 0.15)
      ctx.closePath()
      ctx.fillStyle = sweepGrad
      ctx.fill()
      ctx.restore()

      animId = requestAnimationFrame(animate)
    }

    animate()
    return () => {
      cancelAnimationFrame(animId)
      window.removeEventListener('resize', resize)
    }
  }, [])

  return <canvas ref={canvasRef} className="landing-canvas" />
}

/* ─── SVG Icons for Feature Cards ─── */
const ScanIcon = () => (
  <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <circle cx="11" cy="11" r="8" />
    <line x1="21" y1="21" x2="16.65" y2="16.65" />
    <line x1="11" y1="8" x2="11" y2="14" />
    <line x1="8" y1="11" x2="14" y2="11" />
  </svg>
)

const ShieldIcon = () => (
  <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
    <path d="M9 12l2 2 4-4" />
  </svg>
)

const ChartIcon = () => (
  <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <line x1="18" y1="20" x2="18" y2="10" />
    <line x1="12" y1="20" x2="12" y2="4" />
    <line x1="6" y1="20" x2="6" y2="14" />
  </svg>
)

/* ─── Feature Card Data ─── */
const FEATURES = [
  {
    Icon: ScanIcon,
    title: 'Smart Scanning',
    desc: 'Proprietary AI algorithms scan your codebase in real-time, identifying vulnerabilities before they reach production.',
    iconColor: '#3182ce',
    iconBg: 'rgba(49, 130, 206, 0.12)',
    gradient: 'linear-gradient(135deg, rgba(49, 130, 206, 0.12), rgba(49, 130, 206, 0.03))',
    borderColor: 'rgba(49, 130, 206, 0.25)',
    path: '/scans',
  },
  {
    Icon: ShieldIcon,
    title: 'Compliance Guard',
    desc: 'Ensure your code meets OWASP Top 10, SOC2, and GDPR standards automatically with every commit.',
    iconColor: '#e53e3e',
    iconBg: 'rgba(229, 62, 62, 0.12)',
    gradient: 'linear-gradient(135deg, rgba(229, 62, 62, 0.10), rgba(229, 62, 62, 0.03))',
    borderColor: 'rgba(229, 62, 62, 0.25)',
    path: '/dashboard',
  },
  {
    Icon: ChartIcon,
    title: 'Actionable Insights',
    desc: 'No more false positives. Get direct PR suggestions and automated remediation paths from our AI.',
    iconColor: '#a0aec0',
    iconBg: 'rgba(160, 174, 192, 0.12)',
    gradient: 'linear-gradient(135deg, rgba(160, 174, 192, 0.10), rgba(160, 174, 192, 0.03))',
    borderColor: 'rgba(160, 174, 192, 0.25)',
    path: '/analytics',
  },
]

export function LandingPage() {
  const { user, logout } = useAuth()
  const navigate = useNavigate()
  const [loaded, setLoaded] = useState(false)

  // If user is already logged in, go straight to the dashboard
  useEffect(() => {
    if (user) {
      navigate('/dashboard', { replace: true })
    }
  }, [user, navigate])

  useEffect(() => {
    const timer = setTimeout(() => setLoaded(true), 100)
    return () => clearTimeout(timer)
  }, [])

  return (
    <div className={`landing-page ${loaded ? 'landing-loaded' : ''}`}>
      {/* 3D Holographic Globe Background */}
      <HolographicGlobe />

      {/* Navbar */}
      <nav className="landing-nav">
        <div className="landing-nav-brand">
          <span className="landing-nav-logo">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={{ color: '#3182ce' }}>
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            </svg>
          </span>
          <span className="landing-nav-title">OWASPGuard</span>
        </div>
        <div className="landing-nav-links">
          <button className="landing-nav-link" onClick={() => document.getElementById('features')?.scrollIntoView({ behavior: 'smooth' })}>Features</button>
          <button className="landing-nav-link" onClick={() => navigate('/dashboard')}>Documentation</button>
          <button className="landing-nav-link" onClick={() => navigate('/analytics')}>Pricing</button>
        </div>
        <div className="landing-nav-right">
          <div className="landing-nav-user">
            <span className="landing-nav-avatar">{user?.username?.[0]?.toUpperCase() || '?'}</span>
            <span className="landing-nav-username">{user?.username}</span>
          </div>
          <button className="landing-nav-signout" onClick={user ? logout : () => navigate('/dashboard')}>
            {user ? 'Sign Out' : 'Sign In'}</button>
        </div>
      </nav>

      {/* Hero Section */}
      <section className="landing-hero-section">
        <div className="landing-hero-content">
          <h1 className="landing-hero-heading">
            <span className="landing-hero-line1">AI-Powered Code</span>
            <span className="landing-hero-line2">Security Platform</span>
          </h1>
          <p className="landing-hero-text">
            Automated vulnerability scanning and AI-powered code analysis tailored for modern development workflows.
          </p>
          <div className="landing-hero-buttons">
            <button className="landing-btn-outline" onClick={() => navigate('/scans')}>
              Start Scanning
            </button>
            <button className="landing-btn-filled" onClick={() => navigate('/dashboard')}>
              View Dashboard
            </button>
          </div>
        </div>
      </section>

      {/* Feature Cards */}
      <section className="landing-features" id="features">
        {FEATURES.map((f, i) => (
          <button
            key={f.title}
            className="landing-fcard"
            style={{
              '--fcard-grad': f.gradient,
              '--fcard-border': f.borderColor,
              '--fcard-delay': `${i * 0.15}s`,
            }}
            onClick={() => navigate(f.path)}
          >
            <div className="landing-fcard-icon-box" style={{ background: f.iconBg, color: f.iconColor }}>
              <f.Icon />
            </div>
            <h3 className="landing-fcard-title">{f.title}</h3>
            <p className="landing-fcard-desc">{f.desc}</p>
          </button>
        ))}
      </section>

      {/* Footer */}
      <footer className="landing-foot">
        <span className="landing-foot-brand">OWASPGuard © {new Date().getFullYear()}</span>
        <div className="landing-foot-links">
          <button className="landing-foot-link" onClick={() => navigate('/repos')}>Documentation</button>
          <button className="landing-foot-link" onClick={() => navigate('/settings')}>Privacy</button>
          <button className="landing-foot-link" onClick={() => navigate('/repos')}>GitHub</button>
        </div>
      </footer>
    </div>
  )
}
