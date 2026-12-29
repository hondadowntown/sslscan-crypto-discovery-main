import { useEffect, useRef, useState } from 'react';
import '../landing.css';
import { goTo } from '../utils/route.js';

// Public landing page, shown before sign-in at the site root. Ported from the supplied static
// landing page (index.html, styles.css, script.js). It is self-contained: no API calls, no
// analytics, no external requests. Every class and id is prefixed lp- and the styles are scoped
// to #zeno-landing (landing.css). The only sign-in button is in the product overview dialog; it opens
// /login (SignInPage).

const STAGES = [
  { name: 'Define', eyebrow: 'ESTABLISH THE CONTEXT', title: ['Start with the', 'whole picture.'], description: 'Connect business services, architecture and cryptographic dependencies. Define the scope, capture the evidence and establish a meaningful baseline.', outcome: 'A shared understanding of what matters.', art: 'ARCHITECTURAL INTELLIGENCE', labels: ['CONTEXT', 'SCOPE', 'EVIDENCE', 'ASSETS', 'FLOWS', 'BASELINE'], hue: 0 },
  { name: 'Discover', eyebrow: 'CONNECT CONTEXT TO EVIDENCE', title: ['Make the invisible', 'visible.'], description: 'Bring authorised technical observations into focus. Reconcile what is observed with the expected estate, preserving the gaps and questions that need attention.', outcome: 'An evidence-led view of the cryptographic estate.', art: 'DISCOVERY & RECONCILIATION', labels: ['SOURCES', 'SCOPE', 'COLLECT', 'ASSETS', 'GAPS', 'RECONCILE'], hue: 12 },
  { name: 'Diagnose', eyebrow: 'UNDERSTAND WHAT MATTERS', title: ['Turn evidence', 'into perspective.'], description: 'Interpret findings in the context of critical services, sensitive information and business impact. Make assumptions and uncertainty visible alongside the risk.', outcome: 'Context for defensible, informed decisions.', art: 'CONTEXTUAL RISK INTELLIGENCE', labels: ['IMPACT', 'CONTEXT', 'EVIDENCE', 'RISK', 'GAPS', 'PRIORITY'], hue: 35 },
  { name: 'Design', eyebrow: 'SHAPE THE RESPONSE', title: ['A purposeful path', 'to transition.'], description: 'Connect priorities to practical treatments. Define the target architecture, responsibilities, dependencies and validation criteria for a considered transition.', outcome: 'A prioritised roadmap with clear ownership.', art: 'TREATMENT & TARGET ARCHITECTURE', labels: ['OWNERS', 'TARGET', 'CRITERIA', 'ACTIONS', 'LINKS', 'ROADMAP'], hue: 65 },
  { name: 'Drive', eyebrow: 'MOVE FORWARD WITH EVIDENCE', title: ['Progress you', 'can stand behind.'], description: 'Track implementation and milestones, validate outcomes and reassess residual exposure. Feed new evidence back into the model as your estate evolves.', outcome: 'Visible progress, grounded in validation.', art: 'EXECUTION & REASSESSMENT', labels: ['ACTIONS', 'TRACK', 'VALIDATE', 'REVIEW', 'CHANGE', 'PROGRESS'], hue: -15 },
];
const STEP_TEXT = [
  ['Connect the assessment to business services, objectives and the information that matters.', 'Set system boundaries, focus areas and ownership before gathering detail.', 'Link sources and observations so each architectural assertion has traceable context.', 'Identify the services, applications and technology that support the business.', 'Map information flows and the cryptographic dependencies between assets.', 'Bring the model together into a versioned starting point for the next stage.'],
  ['Identify the approved collectors, inventory inputs and technical evidence sources.', 'Confirm collection boundaries, permissions and the assets to be observed.', 'Gather authorised observations with their source, time and collection context.', 'Associate observations with the services, certificates, software and workloads they describe.', 'Surface missing coverage, unknown ownership and findings that need verification.', 'Reconcile observed assets and flows against the expected architectural baseline.'],
  ['Understand potential consequences for critical services and sensitive information.', 'Connect technical findings to business purpose, dependencies and information lifetime.', 'Review the provenance, relevance and confidence of supporting observations.', 'Frame exposure and risk scenarios in the context of the scoped service.', 'Record assumptions, uncertainty and the additional evidence required.', 'Prioritise decisions using business impact, evidence and transition constraints.'],
  ['Assign accountable owners for treatments, dependencies and decisions.', 'Define the intended architecture and the outcomes the transition should deliver.', 'Agree the evidence and acceptance criteria needed to validate each treatment.', 'Break the response into practical actions, pilots and migration workstreams.', 'Map dependencies and sequence changes across systems and teams.', 'Create a phased roadmap with milestones, decision gates and validation points.'],
  ['Implement the agreed treatments with accountable owners and clear scope.', 'Track milestones, dependencies and emerging issues across the transition.', 'Collect fresh evidence and check outcomes against agreed acceptance criteria.', 'Reassess residual exposure, uncertainties and any changes in assumptions.', 'Feed architecture changes and new observations into the assessment lifecycle.', 'Update the evidence-backed view of progress and inform the next decision.'],
];
const TAB_IDS = ['define', 'discover', 'diagnose', 'design', 'drive'];
const pad = (n) => `0${n}`;

// Hero canvas (orbital light ribbons) and the illustrative scorecard count-up. Shared by the
// landing page and the sign-in page; parts a page does not have (scorecards) are skipped.
function useHeroMotion(rootRef, pausedRef, syncRef, setPaused) {
  useEffect(() => {
    const root = rootRef.current;
    const canvas = root?.querySelector('#lp-quantum');
    const hero = root?.querySelector('.lp-hero');
    const ctx = canvas?.getContext?.('2d', { alpha: false });
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    let alive = true;

    // Scorecards.
    let scoreProgress = 0, scoreFrame = null, scoreLast = null, scoreVisible = false;
    const scoreEls = [...root.querySelectorAll('[data-count]')];
    const paintScores = (progress) => {
      const eased = 1 - Math.pow(1 - progress, 3);
      scoreEls.forEach((el) => {
        const target = Number(el.dataset.count);
        el.textContent = String(Math.round(target * eased));
        const ring = el.closest('.lp-scorecard')?.querySelector('.lp-score-progress');
        if (ring) ring.style.strokeDashoffset = String(263.894 * (1 - (target * eased) / 100));
      });
    };
    const animateScores = (now) => {
      scoreFrame = null;
      if (!alive || pausedRef.current || !scoreVisible || document.hidden || scoreProgress >= 1) { scoreLast = null; return; }
      scoreProgress = Math.min(1, scoreProgress + (scoreLast ? Math.min(now - scoreLast, 60) : 16) / 1800);
      scoreLast = now;
      paintScores(scoreProgress);
      if (scoreProgress < 1) scoreFrame = requestAnimationFrame(animateScores);
    };
    const syncScores = () => {
      if (scoreFrame !== null) cancelAnimationFrame(scoreFrame);
      scoreFrame = null; scoreLast = null;
      if (mq.matches && scoreVisible) { scoreProgress = 1; paintScores(1); return; }
      if (!pausedRef.current && scoreVisible && !document.hidden && scoreProgress < 1) scoreFrame = requestAnimationFrame(animateScores);
    };
    const dash = root.querySelector('.lp-dashboard-view');
    const scoreIO = typeof IntersectionObserver !== 'undefined' && dash
      ? new IntersectionObserver((entries) => { scoreVisible = entries[0].isIntersecting; syncScores(); }, { threshold: 0.2 })
      : null;
    if (scoreIO) scoreIO.observe(dash); else paintScores(1);

    // Canvas.
    let inView = true, width = 0, height = 0, radius = 0, pixelRatio = 1;
    let time = 12, lastTime = 0, frameId = null;
    let pointerX = 0, pointerY = 0, driftX = 0, driftY = 0;
    const colors = [[0, 124, 255], [0, 194, 238], [24, 94, 255], [238, 35, 170], [255, 57, 83]];
    const rgba = (c, a) => `rgba(${c[0]},${c[1]},${c[2]},${a})`;
    const particles = Array.from({ length: 1050 }, (_, i) => ({ phase: (i * 2.3999632297) % (Math.PI * 2), lane: ((i * 0.61803398875) % 1) * 28, speed: 0.14 + (i % 19) * 0.003, size: 0.4 + (i % 7) * 0.11, last: null }));
    const stars = Array.from({ length: 100 }, (_, i) => ({ x: (((Math.sin(i * 47.13) * 43758.5453) % 1) + 1) % 1, y: (((Math.sin(i * 71.71) * 15312.764) % 1) + 1) % 1, size: 0.4 + (i % 3) * 0.25 }));
    const orbit = (angle, lane, t) => {
      const band = (lane - 14) / 14;
      const twist = t * 0.055;
      const r = 1 + band * 0.14 + 0.06 * Math.sin(angle * 3 + twist + band);
      const x = Math.cos(angle) * r;
      const y = Math.sin(angle) * (0.3 + 0.3 * Math.sin(band * 1.9 + twist)) + 0.12 * Math.sin(angle * 2 + band * 2 + twist);
      const z = Math.sin(angle) * 0.3 * Math.cos(band * 1.9 + twist) + band * 0.15;
      const perspective = 1 / (1 + z * 0.35);
      const tilt = -0.43 + 0.07 * Math.sin(t * 0.08);
      const rx = x * Math.cos(tilt) - y * Math.sin(tilt);
      const ry = x * Math.sin(tilt) + y * Math.cos(tilt);
      return { x: width * 0.5 + rx * radius * perspective + driftX, y: height * 0.5 + ry * radius * perspective + driftY, z };
    };
    const draw = (clear = false) => {
      if (!ctx || !width) return;
      ctx.globalCompositeOperation = 'source-over';
      ctx.fillStyle = clear ? '#05070d' : 'rgba(5,7,13,0.17)';
      ctx.fillRect(0, 0, width, height);
      driftX += (pointerX * 22 - driftX) * 0.025;
      driftY += (pointerY * 17 - driftY) * 0.025;
      for (let i = 0; i < 3; i++) {
        const p = orbit(i * 2.1 + 0.6, 13, time);
        const glow = ctx.createRadialGradient(p.x, p.y, 0, p.x, p.y, radius * 0.65);
        glow.addColorStop(0, rgba(colors[i === 0 ? 3 : i === 1 ? 0 : 1], 0.025));
        glow.addColorStop(1, rgba(colors[0], 0));
        ctx.fillStyle = glow; ctx.fillRect(0, 0, width, height);
      }
      ctx.globalCompositeOperation = 'lighter';
      stars.forEach((star, i) => {
        const alpha = 0.12 + 0.13 * Math.sin(time * 0.3 + i);
        ctx.fillStyle = rgba(colors[i % 5], Math.max(0.025, alpha));
        ctx.beginPath(); ctx.arc(star.x * width, star.y * height, star.size, 0, Math.PI * 2); ctx.fill();
      });
      for (let lane = 0; lane < 28; lane++) {
        const color = colors[lane < 11 ? lane % 3 : lane < 21 ? 3 : 4];
        ctx.beginPath();
        for (let step = 0; step <= 170; step++) {
          const p = orbit((step / 170) * Math.PI * 2, lane, time);
          if (!step) ctx.moveTo(p.x, p.y); else ctx.lineTo(p.x, p.y);
        }
        ctx.strokeStyle = rgba(color, clear ? 0.16 : 0.027);
        ctx.lineWidth = lane % 6 === 0 ? 1.3 : 0.6;
        ctx.stroke();
      }
      particles.forEach((particle, i) => {
        const a = particle.phase + time * particle.speed;
        const p = orbit(a, particle.lane, time);
        const color = colors[particle.lane < 11 ? i % 3 : particle.lane < 21 ? 3 : 4];
        const previous = !clear && particle.last ? particle.last : orbit(a - 0.025, particle.lane, time);
        ctx.strokeStyle = rgba(color, 0.16 + 0.24 * (0.5 + 0.5 * Math.sin(a * 2 + particle.lane)));
        ctx.lineWidth = particle.size;
        ctx.beginPath(); ctx.moveTo(previous.x, previous.y); ctx.lineTo(p.x, p.y); ctx.stroke();
        if (i % 23 === 0) {
          ctx.fillStyle = rgba(color, 0.7);
          ctx.beginPath(); ctx.arc(p.x, p.y, 1.1, 0, Math.PI * 2); ctx.fill();
          const glow = ctx.createRadialGradient(p.x, p.y, 0, p.x, p.y, 12);
          glow.addColorStop(0, rgba(color, 0.18)); glow.addColorStop(1, rgba(color, 0));
          ctx.fillStyle = glow; ctx.fillRect(p.x - 12, p.y - 12, 24, 24);
        }
        particle.last = p;
      });
      ctx.globalCompositeOperation = 'source-over';
    };
    const animate = (now) => {
      frameId = null;
      if (!alive || pausedRef.current || !inView || document.hidden || !ctx) return;
      if (!lastTime || now - lastTime >= 28) {
        time += Math.min(lastTime ? (now - lastTime) / 1000 : 0.03, 0.06);
        lastTime = now;
        draw();
      }
      frameId = requestAnimationFrame(animate);
    };
    const syncAnimation = () => {
      if (frameId !== null) cancelAnimationFrame(frameId);
      frameId = null; lastTime = 0;
      if (alive && !pausedRef.current && inView && !document.hidden && ctx) frameId = requestAnimationFrame(animate);
    };
    const resize = () => {
      const bounds = hero.getBoundingClientRect();
      width = bounds.width; height = bounds.height;
      pixelRatio = Math.min(window.devicePixelRatio || 1, 1.6);
      canvas.width = Math.round(width * pixelRatio); canvas.height = Math.round(height * pixelRatio);
      ctx.setTransform(pixelRatio, 0, 0, pixelRatio, 0, 0);
      radius = Math.min(width * 0.46, height * 0.82);
      if (width < 700) radius = width * 0.85;
      particles.forEach((p) => { p.last = null; });
      draw(true);
    };
    const onMove = (e) => { const b = hero.getBoundingClientRect(); pointerX = (e.clientX - b.left) / b.width - 0.5; pointerY = (e.clientY - b.top) / b.height - 0.5; };
    const onLeave = () => { pointerX = 0; pointerY = 0; };
    const onVisible = () => { syncScores(); syncAnimation(); };
    const onReduce = (e) => setPaused(e.matches);
    hero?.addEventListener('pointermove', onMove, { passive: true });
    hero?.addEventListener('pointerleave', onLeave);
    document.addEventListener('visibilitychange', onVisible);
    mq.addEventListener?.('change', onReduce);
    const heroIO = typeof IntersectionObserver !== 'undefined' && hero
      ? new IntersectionObserver((entries) => { inView = entries[0].isIntersecting; syncAnimation(); }, { threshold: 0 })
      : null;
    heroIO?.observe(hero);
    const ro = ctx && typeof ResizeObserver !== 'undefined' ? new ResizeObserver(resize) : null;
    if (ctx) { ro?.observe(hero); resize(); }
    syncRef.current = () => { syncScores(); syncAnimation(); };
    syncAnimation();
    return () => {
      alive = false;
      syncRef.current = () => {};
      if (frameId !== null) cancelAnimationFrame(frameId);
      if (scoreFrame !== null) cancelAnimationFrame(scoreFrame);
      scoreIO?.disconnect(); heroIO?.disconnect(); ro?.disconnect();
      hero?.removeEventListener('pointermove', onMove);
      hero?.removeEventListener('pointerleave', onLeave);
      document.removeEventListener('visibilitychange', onVisible);
      mq.removeEventListener?.('change', onReduce);
    };
  }, [rootRef, pausedRef, syncRef, setPaused]);
}

export default function LandingPage() {
  const rootRef = useRef(null);
  const dialogRef = useRef(null);
  const stripRef = useRef(null);
  const tabRefs = useRef([]);
  const reduceMotion = typeof window !== 'undefined' && window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)').matches : false;
  const [stage, setStage] = useState(0);
  const [openNode, setOpenNode] = useState(-1);
  const [menuOpen, setMenuOpen] = useState(false);
  const [paused, setPaused] = useState(reduceMotion);
  const pausedRef = useRef(paused);
  const syncRef = useRef(() => {});
  const s = STAGES[stage];

  function selectStage(index, focus = false) {
    setStage(index);
    setOpenNode(-1);
    if (focus) tabRefs.current[index]?.focus();
    const strip = stripRef.current;
    const tab = tabRefs.current[index];
    if (strip && tab && strip.scrollWidth > strip.clientWidth) strip.scrollTo({ left: tab.offsetLeft - strip.offsetLeft - 12, behavior: 'smooth' });
  }
  function onTabKey(event, index) {
    const map = { ArrowRight: (index + 1) % 5, ArrowLeft: (index + 4) % 5, Home: 0, End: 4 };
    if (event.key in map) { event.preventDefault(); selectStage(map[event.key], true); }
  }
  function openBrief() { setMenuOpen(false); dialogRef.current?.showModal?.(); }
  // The only way in from the landing page: the product overview dialog ("Clarity starts with context.").
  function login() { dialogRef.current?.close(); goTo('/login'); }

  // In-page links scroll here; the app keeps the URL for its own routes.
  function onRootClick(event) {
    const link = event.target.closest?.('a[href^="#"]');
    if (link) {
      event.preventDefault();
      const id = link.getAttribute('href').slice(1);
      const el = id ? document.getElementById(id) : null;
      const offset = window.innerWidth <= 700 ? 24 : 100;
      const top = el ? el.getBoundingClientRect().top + window.scrollY - offset : 0;
      window.scrollTo({ top, behavior: reduceMotion ? 'auto' : 'smooth' });
      setMenuOpen(false);
    }
    if (!event.target.closest?.('.lp-life-node')) setOpenNode(-1);
  }

  useEffect(() => { pausedRef.current = paused; syncRef.current(); }, [paused]);

  useEffect(() => {
    const onKey = (e) => { if (e.key === 'Escape') { setOpenNode(-1); setMenuOpen(false); } };
    const wide = window.matchMedia('(min-width: 701px)');
    const onWide = (e) => { if (e.matches) setMenuOpen(false); };
    document.addEventListener('keydown', onKey);
    wide.addEventListener?.('change', onWide);
    return () => { document.removeEventListener('keydown', onKey); wide.removeEventListener?.('change', onWide); };
  }, []);

  // Reveal on scroll.
  useEffect(() => {
    const root = rootRef.current;
    if (!root || typeof IntersectionObserver === 'undefined') { root?.querySelectorAll('.lp-reveal').forEach((el) => el.classList.add('lp-visible')); return undefined; }
    const io = new IntersectionObserver((entries) => entries.forEach((entry) => {
      if (entry.isIntersecting) { entry.target.classList.add('lp-visible'); io.unobserve(entry.target); }
    }), { threshold: 0.08 });
    root.querySelectorAll('.lp-reveal').forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, []);

  useHeroMotion(rootRef, pausedRef, syncRef, setPaused);

  function onDialogClick(event) {
    const d = dialogRef.current;
    if (event.target !== d) return;
    const b = d.getBoundingClientRect();
    if (event.clientX < b.left || event.clientX > b.right || event.clientY < b.top || event.clientY > b.bottom) d.close();
  }

  return (
    // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-static-element-interactions
    <div id="zeno-landing" ref={rootRef} className={paused ? 'lp-motion-paused' : ''} onClick={onRootClick}>
      <a className="lp-skip-link" href="#lp-main">Skip to content</a>
      <header className="lp-header">
        <a className="lp-brand" href="#" aria-label="ZENO home"><img src="/zeno-logo.png" width="813" height="239" alt="ZENO Quantum Clarity" /></a>
        <nav className="lp-desktop-nav" aria-label="Main navigation">
          <a href="#lp-platform">The platform</a><a href="#lp-methodology">5D methodology</a><a href="#lp-capabilities">Capabilities</a>
        </nav>
        <button type="button" className="lp-button lp-button-small lp-brief-trigger" onClick={openBrief}>Explore ZENO <span aria-hidden="true">↗</span></button>
        <button type="button" className="lp-menu-toggle" aria-expanded={menuOpen} aria-controls="lp-mobile-nav" aria-label={menuOpen ? 'Close navigation' : 'Open navigation'} onClick={() => setMenuOpen((v) => !v)}><span /><span /></button>
        <nav id="lp-mobile-nav" className="lp-mobile-nav" aria-label="Mobile navigation" hidden={!menuOpen}>
          <a href="#lp-platform">The platform</a><a href="#lp-methodology">5D methodology</a><a href="#lp-capabilities">Capabilities</a>
          <button type="button" className="lp-brief-trigger" onClick={openBrief}>Explore ZENO ↗</button>
        </nav>
      </header>
      <main id="lp-main">
        <section className="lp-hero" id="lp-platform" aria-labelledby="lp-hero-title">
          <canvas id="lp-quantum" aria-hidden="true" />
          <div className="lp-hero-vignette" />
          <div className="lp-hero-content">
            <p className="lp-eyebrow"><span /> ARCHITECTURE-LED QUANTUM READINESS</p>
            <h1 id="lp-hero-title">POST QUANTUM<br /><span>CLARITY.</span></h1>
            <p className="lp-hero-description">Understand what matters.<br className="lp-mobile-break" /> Shape what comes next.</p>
            <a className="lp-button lp-button-primary" href="#lp-methodology">Discover the 5D approach <span aria-hidden="true">↗</span></a>
          </div>
          <div className="lp-hero-bottom">
            <a className="lp-scroll-cue lp-micro" href="#lp-methodology"><span className="lp-scroll-line" /> SCROLL TO EXPLORE</a>
            <button type="button" id="lp-motion-toggle" className="lp-motion-toggle" aria-pressed={paused} aria-label={paused ? 'Resume animations' : 'Pause animations'} onClick={() => setPaused((v) => !v)}>
              <span className="lp-pause-icon" aria-hidden="true">{paused ? '▷' : 'Ⅱ'}</span><span id="lp-motion-label">{paused ? 'Resume motion' : 'Pause motion'}</span>
            </button>
          </div>
        </section>
        <div className="lp-spectrum-line" aria-hidden="true" />
        <section className="lp-method-section lp-section-shell" id="lp-methodology" aria-labelledby="lp-method-title">
          <div className="lp-section-intro lp-reveal"><p className="lp-micro lp-section-kicker">01 / THE ZENO APPROACH</p><div><h2 id="lp-method-title">Complexity, meet clarity.</h2><p>Five connected stages. One clear direction.<br />From understanding your estate to shaping your quantum transition.</p></div><span className="lp-section-symbol" aria-hidden="true">5D<span>↗</span></span></div>
          <div className="lp-method-tabs lp-reveal" role="tablist" aria-label="5D methodology" ref={stripRef}>
            {STAGES.map((st, i) => (
              <button key={st.name} type="button" role="tab" id={`lp-tab-${TAB_IDS[i]}`} aria-selected={i === stage} aria-controls="lp-method-panel" tabIndex={i === stage ? 0 : -1}
                ref={(el) => { tabRefs.current[i] = el; }} onClick={() => selectStage(i)} onKeyDown={(e) => onTabKey(e, i)}>
                <span className="lp-micro">{pad(i + 1)}</span>{st.name.toUpperCase()}<span className="lp-tab-dot" />
              </button>
            ))}
          </div>
          <div id="lp-method-panel" className="lp-method-panel lp-reveal lp-panel-changing" role="tabpanel" aria-labelledby={`lp-tab-${TAB_IDS[stage]}`} tabIndex={0} style={{ '--stage-hue': `${s.hue}deg` }}>
            <div className="lp-method-art lp-lifecycle-art">
              <div className="lp-art-grid" aria-hidden="true" />
              <div className="lp-lifecycle" role="group" aria-label={`${s.name} lifecycle: six steps, starting at the top and proceeding clockwise`}>
                <div className="lp-life-field" aria-hidden="true"><div className="lp-life-ring lp-ring-one" /><div className="lp-life-ring lp-ring-two" /><div className="lp-life-ring lp-ring-three" /><div className="lp-life-orbit"><i /></div><span className="lp-life-arrow">›</span></div>
                <div className="lp-life-center"><span className="lp-logo-symbol"><img src="/zeno-icon.png" alt="Official ZENO emblem" width="256" height="256" /></span><span className="lp-micro" id="lp-life-center-label">{pad(stage + 1)} / {s.name.toUpperCase()}</span></div>
                {s.labels.map((label, i) => (
                  <button key={i} type="button" className={`lp-life-node lp-node-${i + 1}${openNode === i ? ' lp-is-open' : ''}`} style={{ '--node-index': i }}
                    aria-describedby={`lp-life-tip-${i + 1}`} aria-expanded={openNode === i} aria-label={`Step ${i + 1}: ${label}`}
                    onClick={() => setOpenNode((v) => (v === i ? -1 : i))}>
                    <span className="lp-node-number">{pad(i + 1)}</span><span className="lp-node-label">{label}</span>
                    <span className="lp-life-tooltip" id={`lp-life-tip-${i + 1}`} role="tooltip">{STEP_TEXT[stage][i]}</span>
                  </button>
                ))}
              </div>
              <div className="lp-art-caption lp-micro"><span id="lp-art-label">{s.art}</span><span id="lp-art-counter">{pad(stage + 1)} / 05</span></div>
              <p className="lp-lifecycle-hint lp-micro">START AT 01 · FOLLOW CLOCKWISE · EXPLORE EACH STEP</p>
            </div>
            <div className="lp-method-copy" key={stage}>
              <p id="lp-stage-eyebrow" className="lp-micro lp-stage-eyebrow">{pad(stage + 1)} / {s.eyebrow}</p>
              <h3 id="lp-stage-title">{s.title[0]}<br />{s.title[1]}</h3>
              <p id="lp-stage-description">{s.description}</p>
              <div className="lp-stage-outcome"><span className="lp-micro">THE OUTCOME</span><span id="lp-stage-outcome">{s.outcome}</span></div>
              <button type="button" className="lp-next-stage" id="lp-next-stage" onClick={() => selectStage((stage + 1) % 5, true)}>Next: {STAGES[(stage + 1) % 5].name} <span aria-hidden="true">↗</span></button>
            </div>
          </div>
        </section>
        <section className="lp-cap-section lp-section-shell" id="lp-capabilities" aria-labelledby="lp-cap-title">
          <div className="lp-section-intro lp-reveal"><p className="lp-micro lp-section-kicker">02 / INTELLIGENCE THAT CONNECTS</p><div><h2 id="lp-cap-title">From architecture.<br />To informed action.</h2><p>Bring technical context and executive perspective<br className="lp-desktop-break" /> into the same conversation.</p></div></div>
          <div className="lp-cap-journey">
        <article className="lp-cap-chapter lp-reveal" id="lp-architectural-intelligence">
          <div className="lp-chapter-copy"><span className="lp-chapter-number lp-micro">01 / DEFINE</span><h3>Architectural<br />intelligence.</h3><p className="lp-chapter-lede">The whole estate. A common language.</p><p>The Architectural Canvas (ACE) connects business services, information, applications and technology in a structured model. ArchiMate-standard notation gives stakeholders a shared visual language; SABSA’s business-driven approach to domain modelling keeps business purpose and ownership in view.</p><p>Capture dependencies, boundaries and source evidence together, building a baseline that gives every subsequent observation context.</p><div className="lp-chapter-tags"><span>ArchiMate models</span><span>Domain modelling</span><span>Evidence provenance</span></div><div className="lp-standards-links lp-micro"><a href="https://help.opengroup.org/hc/en-us/articles/32115987894930-How-the-ArchiMate-Language-and-the-TOGAF-Standard-Complement-Each-Other" target="_blank" rel="noreferrer">ABOUT ARCHIMATE ↗</a><a href="https://sabsa.org/home/" target="_blank" rel="noreferrer">ABOUT SABSA ↗</a></div></div>
          <div className="lp-feature-visual lp-architecture-view" role="img" aria-label="Illustrative architectural canvas linking business, application and technology domains">
            <div className="lp-visual-head lp-micro"><span>ARCHITECTURAL CANVAS</span><span className="lp-view-mark">ILLUSTRATIVE VIEW</span></div>
            <div className="lp-canvas-model"><div className="lp-model-layer lp-business-layer"><span className="lp-layer-name lp-micro">BUSINESS DOMAIN</span><div className="lp-model-nodes"><span>Business service<i>Value &amp; ownership</i></span><b>→</b><span>Information asset<i>Purpose &amp; sensitivity</i></span></div></div><div className="lp-layer-connector" aria-hidden="true">↓<span>serves / realises</span>↓</div><div className="lp-model-layer lp-application-layer"><span className="lp-layer-name lp-micro">APPLICATION DOMAIN</span><div className="lp-model-nodes"><span>Application service<i>Behaviour &amp; interfaces</i></span><b>→</b><span>Data flow<i>Dependencies &amp; trust</i></span></div></div><div className="lp-layer-connector" aria-hidden="true">↓<span>supports / enables</span>↓</div><div className="lp-model-layer lp-technology-layer"><span className="lp-layer-name lp-micro">TECHNOLOGY DOMAIN</span><div className="lp-model-nodes"><span>Platform &amp; network<i>Runtime &amp; connectivity</i></span><b>→</b><span>Crypto dependency<i>Protection &amp; evidence</i></span></div></div></div><div className="lp-visual-foot lp-micro"><span className="lp-status-dot"></span> BUSINESS CONTEXT → STRUCTURED ARCHITECTURE</div>
          </div>
        </article>
        <article className="lp-cap-chapter lp-reveal" id="lp-discovery">
          <div className="lp-chapter-copy"><span className="lp-chapter-number lp-micro">02 / DISCOVER</span><h3>Discover the<br />cryptographic estate.</h3><p className="lp-chapter-lede">Find the assets. Connect the evidence.</p><p>Discovery brings technical observations into the architectural picture: network services and TLS endpoints, certificates and keys, software libraries, cloud workloads and cryptographic dependencies.</p><p>Bring collector evidence and inventory inputs together, map observations to assets and flows, and surface what still needs verification. Scope, provenance and reconciliation keep discovery connected to the business.</p><div className="lp-chapter-tags"><span>Asset inventory</span><span>Certificates &amp; protocols</span><span>Software &amp; cloud</span></div></div>
          <div className="lp-feature-visual lp-discovery-view"><div className="lp-visual-head lp-micro"><span>DISCOVERY &amp; RECONCILIATION</span><span className="lp-view-mark">ILLUSTRATIVE VIEW</span></div><div className="lp-discovery-body"><div className="lp-radar" aria-hidden="true"><span></span><span></span><span></span><div className="lp-radar-sweep"></div><i></i><i></i><i></i><i></i><b>↗</b></div><div className="lp-asset-list"><div><span className="lp-asset-icon">↔</span><span>Network &amp; TLS<small>Endpoints · services · protocols</small></span><i></i></div><div><span className="lp-asset-icon">◇</span><span>Certificates &amp; keys<small>Identity · ownership · lifecycle</small></span><i></i></div><div><span className="lp-asset-icon">⌘</span><span>Software &amp; libraries<small>Components · crypto dependencies</small></span><i></i></div><div><span className="lp-asset-icon">☁</span><span>Cloud &amp; workloads<small>Platforms · managed services</small></span><i></i></div></div></div><div className="lp-discovery-route lp-micro"><span>COLLECT</span><b>→</b><span>MAP</span><b>→</b><span>RECONCILE</span><b>→</b><span>VERIFY</span></div></div>
        </article>
        <article className="lp-cap-chapter lp-reveal" id="lp-diagnose">
          <div className="lp-chapter-copy"><span className="lp-chapter-number lp-micro">03 / DIAGNOSE</span><h3>Make risk<br />meaningful.</h3><p className="lp-chapter-lede">Technical exposure. Business perspective.</p><p>Break the assessment into the questions that matter: which services depend on cryptography, how long information must remain protected, where exposure sits, and what the consequences could be.</p><p>Quantum readiness analysis brings evidence coverage, dependencies and migration constraints into the risk conversation. Make assumptions, confidence and outstanding gaps visible alongside priorities.</p><div className="lp-chapter-tags"><span>Business impact</span><span>Readiness analysis</span><span>Evidence confidence</span></div></div>
          <div className="lp-feature-visual lp-risk-view"><div className="lp-visual-head lp-micro"><span>RISK &amp; QUANTUM READINESS</span><span className="lp-view-mark">ILLUSTRATIVE VIEW</span></div><div className="lp-risk-body"><div className="lp-risk-matrix-wrap"><span className="lp-matrix-axis lp-micro">BUSINESS IMPACT ↑</span><div className="lp-risk-matrix" aria-hidden="true"><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><span className="lp-risk-point lp-rp-one"></span><span className="lp-risk-point lp-rp-two"></span><span className="lp-risk-point lp-rp-three"></span></div><span className="lp-matrix-axis lp-micro">EXPOSURE →</span></div><div className="lp-risk-dimensions"><div><span>Service criticality</span><i style={{'--fill': '86%', '--tone': 'var(--red)'}}></i></div><div><span>Information lifetime</span><i style={{'--fill': '72%', '--tone': 'var(--magenta)'}}></i></div><div><span>Migration complexity</span><i style={{'--fill': '61%', '--tone': 'var(--blue)'}}></i></div><div><span>Evidence confidence</span><i style={{'--fill': '78%', '--tone': 'var(--cyan)'}}></i></div><p className="lp-micro">CONTEXT + EVIDENCE<br />→ INFORMED PRIORITIES</p></div></div></div>
        </article>
        <article className="lp-cap-chapter lp-reveal" id="lp-design">
          <div className="lp-chapter-copy"><span className="lp-chapter-number lp-micro">04 / DESIGN</span><h3>Design the<br />way forward.</h3><p className="lp-chapter-lede">A transition with purpose and sequence.</p><p>Translate priorities into a target architecture and a practical treatment roadmap. Connect each workstream to an owner, its dependencies and the evidence needed to validate success.</p><p>Sequence pilots, platform changes and migration waves around business constraints. A phased view makes milestones, decision gates and handovers easier to understand.</p><div className="lp-chapter-tags"><span>Target architecture</span><span>Treatment roadmap</span><span>Dependencies &amp; milestones</span></div></div>
          <div className="lp-feature-visual lp-gantt-view"><div className="lp-visual-head lp-micro"><span>TRANSITION ROADMAP</span><span className="lp-view-mark">ILLUSTRATIVE PLAN</span></div><div className="lp-gantt"><div className="lp-gantt-header"><span>WORKSTREAM</span><span>W01</span><span>W02</span><span>W03</span><span>W04</span><span>W05</span><span>W06</span></div><div className="lp-gantt-row"><span>Target architecture</span><div><i style={{'--start': '0%', '--length': '32%', '--bar': 'var(--cyan)'}}><b>DEFINE</b></i></div></div><div className="lp-gantt-row"><span>Platform readiness</span><div><i style={{'--start': '16.6%', '--length': '43%', '--bar': 'var(--blue)'}}><b>PREPARE</b></i></div></div><div className="lp-gantt-row"><span>Pilot &amp; validation</span><div><i style={{'--start': '33.3%', '--length': '31%', '--bar': 'var(--magenta)'}}><b>VALIDATE</b></i></div></div><div className="lp-gantt-row"><span>Migration waves</span><div><i style={{'--start': '50%', '--length': '47%', '--bar': 'var(--red)'}}><b>TRANSITION</b></i></div></div><div className="lp-gantt-row"><span>Assurance review</span><div><i className="lp-gantt-milestone" style={{'--start': '92%', '--length': '0%', '--bar': 'var(--cyan)'}}></i></div></div></div><div className="lp-roadmap-legend lp-micro"><span>◇ DECISION GATE</span><span>LINKED OWNERS · CLEAR CRITERIA</span></div></div>
        </article>
        <article className="lp-cap-chapter lp-reveal" id="lp-drive">
          <div className="lp-chapter-copy"><span className="lp-chapter-number lp-micro">05 / DRIVE</span><h3>Keep change<br />in motion.</h3><p className="lp-chapter-lede">Crypto-agility is an operating discipline.</p><p>Feed architecture changes, fresh observations and validation evidence back into the lifecycle. Keep dependencies, priorities and treatment decisions aligned as the estate evolves.</p><p>Connect implementation tracking with reassessment, so a platform change or new cryptographic requirement can trigger review of the right services, owners and evidence. Build a repeatable rhythm for crypto-agility operations.</p><div className="lp-chapter-tags"><span>Change feedback</span><span>Outcome validation</span><span>Crypto-agility operations</span></div></div>
          <div className="lp-feature-visual lp-ops-view"><div className="lp-visual-head lp-micro"><span>CONTINUOUS CRYPTO-AGILITY</span><span className="lp-view-mark">ILLUSTRATIVE VIEW</span></div><div className="lp-ops-loop"><div className="lp-ops-energy" aria-hidden="true"></div><span className="lp-ops-node lp-ops-top">01<small>OBSERVE CHANGE</small></span><span className="lp-ops-node lp-ops-right">02<small>ASSESS IMPACT</small></span><span className="lp-ops-node lp-ops-bottom">03<small>ADAPT &amp; VALIDATE</small></span><span className="lp-ops-node lp-ops-left">04<small>REFRESH CONTEXT</small></span><span className="lp-logo-symbol lp-ops-emblem"><img src="/zeno-icon.png" width="256" height="256" alt="ZENO emblem" /></span></div><div className="lp-visual-foot lp-micro"><span className="lp-status-dot"></span> NEW EVIDENCE → UPDATED CONTEXT → NEXT DECISION</div></div>
        </article>
        <article className="lp-cap-chapter lp-dashboard-chapter lp-reveal" id="lp-executive-dashboard">
          <div className="lp-chapter-copy"><span className="lp-chapter-number lp-micro">06 / EXECUTIVE INTELLIGENCE</span><h3>The executive<br />perspective.</h3><p className="lp-chapter-lede">A clear signal for the next decision.</p><p>The PQC executive dashboard brings readiness, evidence coverage, migration progress and assurance into a balanced scorecard. See the wider picture, then explore the perspectives behind each indicator.</p><p>Connect technical detail with business priorities through scoped measures, visible trends and treatment progress — with the context leaders need to ask better questions.</p><div className="lp-chapter-tags"><span>Readiness scorecards</span><span>Scoped indicators</span><span>Executive perspectives</span></div></div>
          <div className="lp-feature-visual lp-dashboard-view" aria-label="Illustrative PQC executive dashboard with demonstration scores"><div className="lp-visual-head lp-micro"><span>PQC EXECUTIVE DASHBOARD</span><span className="lp-view-mark">ILLUSTRATIVE SCORECARD</span></div><div className="lp-dashboard-summary"><span className="lp-micro">QUANTUM READINESS<br /><small>CONNECTED PERSPECTIVES</small></span><span><b data-count="72">0</b><i>/ 100</i></span><svg viewBox="0 0 160 50" aria-label="Illustrative readiness trend"><defs><linearGradient id="lp-trend-gradient"><stop stopColor="#087cff"/><stop offset=".45" stopColor="#00c5ee"/><stop offset=".75" stopColor="#ed28b5"/><stop offset="1" stopColor="#ff4057"/></linearGradient></defs><path d="M0 43 16 37 30 39 44 28 60 31 77 19 91 22 107 13 122 16 140 7 160 3" fill="none" stroke="url(#lp-trend-gradient)" strokeWidth="2"/><path className="lp-trend-tracer" d="M0 43 16 37 30 39 44 28 60 31 77 19 91 22 107 13 122 16 140 7 160 3" fill="none" stroke="#e6f6ff" strokeWidth="2"/></svg></div><div className="lp-scorecard-grid"><div className="lp-scorecard" style={{'--score-color': 'var(--blue)'}}><div className="lp-score-ring"><svg viewBox="0 0 100 100" aria-hidden="true"><circle className="lp-score-track" cx="50" cy="50" r="42"/><circle className="lp-score-progress" cx="50" cy="50" r="42"/></svg><span data-count="82">0</span></div><span className="lp-score-label">Evidence coverage</span><span className="lp-micro lp-score-caption">TRACEABLE CONTEXT</span></div><div className="lp-scorecard" style={{'--score-color': 'var(--cyan)'}}><div className="lp-score-ring"><svg viewBox="0 0 100 100" aria-hidden="true"><circle className="lp-score-track" cx="50" cy="50" r="42"/><circle className="lp-score-progress" cx="50" cy="50" r="42"/></svg><span data-count="76">0</span></div><span className="lp-score-label">Crypto-agility</span><span className="lp-micro lp-score-caption">CAPACITY FOR CHANGE</span></div><div className="lp-scorecard" style={{'--score-color': 'var(--magenta)'}}><div className="lp-score-ring"><svg viewBox="0 0 100 100" aria-hidden="true"><circle className="lp-score-track" cx="50" cy="50" r="42"/><circle className="lp-score-progress" cx="50" cy="50" r="42"/></svg><span data-count="68">0</span></div><span className="lp-score-label">Migration progress</span><span className="lp-micro lp-score-caption">TRANSITION OUTLOOK</span></div><div className="lp-scorecard" style={{'--score-color': 'var(--red)'}}><div className="lp-score-ring"><svg viewBox="0 0 100 100" aria-hidden="true"><circle className="lp-score-track" cx="50" cy="50" r="42"/><circle className="lp-score-progress" cx="50" cy="50" r="42"/></svg><span data-count="91">0</span></div><span className="lp-score-label">Assurance</span><span className="lp-micro lp-score-caption">VALIDATION COVERAGE</span></div></div><div className="lp-dashboard-footer lp-micro"><span>EXAMPLE DATA</span><span>READINESS · COVERAGE · PROGRESS · ASSURANCE</span></div></div>
        </article>
      </div>
    </section>
        <section className="lp-closing lp-section-shell lp-reveal" aria-labelledby="lp-closing-title">
          <p className="lp-micro">THE NEXT PERSPECTIVE STARTS HERE</p>
          <h2 id="lp-closing-title">A clearer view.<br /><span>A confident next step.</span></h2>
          <button type="button" className="lp-button lp-button-primary lp-brief-trigger" onClick={openBrief}>Explore ZENO <span aria-hidden="true">↗</span></button>
          <div className="lp-closing-orbit" aria-hidden="true" />
        </section>
      </main>
      <footer className="lp-footer">
        <a className="lp-brand" href="#" aria-label="Back to ZENO home"><img src="/zeno-logo.png" alt="ZENO Quantum Clarity" width="813" height="239" loading="lazy" /></a>
        <p className="lp-micro">POST QUANTUM CLARITY</p>
        <span className="lp-micro lp-copyright">© 2027 ZENO. All Rights Reserved.</span>
        <a href="#lp-platform" className="lp-back-top lp-micro">BACK TO TOP ↑</a>
      </footer>
      {/* eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-noninteractive-element-interactions */}
      <dialog id="lp-product-dialog" ref={dialogRef} aria-labelledby="lp-dialog-title" onClick={onDialogClick}>
        <button type="button" className="lp-dialog-close" aria-label="Close product overview" onClick={() => dialogRef.current?.close()}>×</button>
        <p className="lp-micro">ZENO / PRODUCT OVERVIEW</p>
        <h2 id="lp-dialog-title">Clarity starts<br />with context.</h2>
        <p>ZENO brings an architecture-led perspective to quantum readiness through its DEFINE, DISCOVER, DIAGNOSE, DESIGN and DRIVE methodology.</p>
        <div className="lp-dialog-detail">
          <span className="lp-micro">AVAILABLE TODAY</span>
          <p>Separate local prototypes for the Architectural Canvas and PQC executive dashboard. Executive demonstrations use synthetic data.</p>
          <span className="lp-micro">THE DIRECTION</span>
          <p>A connected 5D lifecycle linking architecture, discovery evidence, contextual risk, treatment and progress.</p>
        </div>
        <button type="button" className="lp-button lp-button-primary lp-dialog-login" onClick={login}>Log in <span aria-hidden="true">→</span></button>
        <p className="lp-dialog-footnote">An initial product showcase. Integrated lifecycle capabilities are product direction.</p>
      </dialog>
    </div>
  );
}

// Sign-in page in the landing style (prompt 27): same header, hero light field and colours. The form
// itself stays in App.jsx (children) so sign-in keeps its existing behaviour.
export function SignInPage({ children }) {
  const rootRef = useRef(null);
  const reduceMotion = typeof window !== 'undefined' && window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)').matches : false;
  const [paused, setPaused] = useState(reduceMotion);
  const pausedRef = useRef(paused);
  const syncRef = useRef(() => {});
  useEffect(() => { pausedRef.current = paused; syncRef.current(); }, [paused]);
  useHeroMotion(rootRef, pausedRef, syncRef, setPaused);
  return (
    <div id="zeno-landing" ref={rootRef} className={`lp-signin${paused ? ' lp-motion-paused' : ''}`}>
      <header className="lp-header">
        <a className="lp-brand" href="/" aria-label="ZENO home"><img src="/zeno-logo.png" width="813" height="239" alt="ZENO Quantum Clarity" /></a>
        <a className="lp-signin-home lp-micro" href="/">← BACK TO HOME</a>
      </header>
      <main id="lp-main" className="lp-hero lp-signin-hero">
        <canvas id="lp-quantum" aria-hidden="true" />
        <div className="lp-hero-vignette" />
        <div className="lp-signin-wrap">{children}</div>
        <div className="lp-hero-bottom">
          <span className="lp-micro">POST QUANTUM CLARITY</span>
          <button type="button" id="lp-motion-toggle" className="lp-motion-toggle" aria-pressed={paused} aria-label={paused ? 'Resume animations' : 'Pause animations'} onClick={() => setPaused((v) => !v)}>
            <span className="lp-pause-icon" aria-hidden="true">{paused ? '▷' : 'Ⅱ'}</span><span>{paused ? 'Resume motion' : 'Pause motion'}</span>
          </button>
        </div>
      </main>
    </div>
  );
}
