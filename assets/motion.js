// One frame clock per document. Dormant effects don't request frames.
export const reduced = matchMedia('(prefers-reduced-motion: reduce)');
const jobs = new Map();
const step = 1000 / 60;
let frame = 0, last = null, next = 0;

function hasWork() {
  for (const job of jobs.values()) if (job.visible && job.running) return true;
  return false;
}
function reconcile() {
  const active = !document.hidden && !reduced.matches && hasWork();
  if (active && !frame) frame = requestAnimationFrame(tick);
  if (!active) {
    if (frame) cancelAnimationFrame(frame);
    frame = 0;
    last = null;
  }
}

function tick(now) {
  frame = 0;
  // Keep fractional time on 90/120/144 Hz displays.
  if (last === null || now >= next - 1) {
    const elapsed = last === null ? 0 : now - last;
    next = last === null || now - next > step ? now + step : next + step;
    last = now;
    for (const job of jobs.values()) {
      if (job.running && job.visible) {
        job.running = job.draw(job.fresh ? 0 : elapsed) !== false;
        job.fresh = false;
      }
    }
  }
  reconcile();
}

const observer = new IntersectionObserver(entries => {
  for (const entry of entries) {
    const job = jobs.get(entry.target);
    job.visible = entry.isIntersecting;
    job.fresh = true;
  }
  reconcile();
});
export function animate(element, draw) {
  const job = { draw, visible:false, running:false, fresh:true };
  jobs.set(element, job);
  observer.observe(element);
  return (running = true) => {
    if (!job.running) job.fresh = true;
    job.running = running;
    reconcile();
  };
}
document.addEventListener('visibilitychange', reconcile);
reduced.addEventListener('change', reconcile);

// Reposition only when layout or scrolling settles. No per-frame DOM scans.
export function placeToggle(button, moved = () => {}) {
  let lift = 0, timer;
  function place() {
    if (button.hidden || document.body.classList.contains('nav-open')) return;
    const box = button.getBoundingClientRect();
    const base = box.bottom + lift;
    const obstacles = [...document.querySelectorAll('iframe, button, a, input, select, textarea, summary, .file-button')]
      .filter(el => el !== button && !el.closest('[hidden]'))
      .map(el => el.getBoundingClientRect())
      .filter(r => r.height > 1 && r.right > box.left - 6 && r.left < box.right + 6 && r.top < base + 6)
      .sort((a,b) => b.bottom - a.bottom);
    let bottom = base;
    for (const rect of obstacles) {
      if (rect.bottom < bottom - box.height - 6) break;
      if (rect.top < bottom + 6 && rect.top > Math.max(100, base - 200)) bottom = rect.top - 6;
    }
    const next = Math.ceil(base - bottom);
    if (next !== lift) {
      lift = next;
      button.style.setProperty('--ember-lift', lift + 'px');
      moved();
    }
  }
  function schedule() {
    clearTimeout(timer);
    timer = setTimeout(place, 90);
  }
  const resize = new ResizeObserver(schedule);
  resize.observe(button);
  resize.observe(document.querySelector('main'));
  window.addEventListener('scroll', schedule, { passive:true });
  window.addEventListener('resize', schedule);
  window.addEventListener('hashchange', schedule);
}
