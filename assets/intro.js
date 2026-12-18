import { animate, reduced } from './motion.js';

const colors = ['#EA580C', '#F59E0B', '#FEF3C7'];
const clamp = n => Math.max(0, Math.min(1,n));
const smooth = n => n*n*(3-2*n);

export function brandIntro(wake) {
  const heading = document.querySelector('.brand-intro');
  const label = heading.querySelector('span');
  const canvas = heading.querySelector('canvas');
  const replay = document.querySelector('.replay');
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const duration = 1600;
  let time = duration, width, height, groups, edges;
  let ripple = 1, px = 0, py = 0;

  // Sample the actual local font once per size. Only the live DOM type remains at rest.
  function sample() {
    const css = getComputedStyle(heading);
    const text = label.textContent;
    const mask = document.createElement('canvas');
    width = mask.width = canvas.clientWidth;
    height = mask.height = canvas.clientHeight;
    if (!width || !height) return;
    const dpr = Math.min(devicePixelRatio || 1, 2);
    canvas.width = width*dpr;
    canvas.height = height*dpr;
    ctx.setTransform(dpr,0,0,dpr,0,0);
    const pen = mask.getContext('2d', {willReadFrequently:true});
    pen.font = css.fontWeight + ' ' + css.fontSize + ' ' + css.fontFamily;
    pen.letterSpacing = css.letterSpacing;
    const m = pen.measureText(text);
    const baseline = (m.fontBoundingBoxAscent - m.fontBoundingBoxDescent) || parseFloat(css.fontSize)*.73;
    pen.translate(12, (height+baseline)/2);
    pen.scale((width-24)/m.width, 1);
    pen.fillText(text, 0, 0);
    const pixels = pen.getImageData(0,0,width,height).data;
    groups = colors.map(()=>[]);
    edges = [];
    const density = Math.min(1, 420/width);
    for (let y=1;y<height-1;y++) for (let x=1;x<width-1;x++) {
      const i = (y*width+x)*4+3;
      if (pixels[i]<110) continue;
      const edge = pixels[i-4]<110 || pixels[i+4]<110 || pixels[i-4*width]<110 || pixels[i+4*width]<110;
      if (!edge && Math.random() > .48*density) continue;
      const seed = Math.random();
      // Two counter-rotating ribbons plus scattered sparks at their edges.
      const lane = Math.random()<.5 ? -1 : 1;
      const offset = Math.random()*2-1;
      const scatter = Math.random()**2;
      const particle = { x,y, offset, lane,
        drift: (Math.random()-.5)*(.11+.67*scatter),
        phase:Math.random()*6.283,
        delay: .24*x/width + Math.random()*.16, size:.65+Math.random()*.92 };
      groups[seed<.18 ? 0 : seed<.74 ? 1 : 2].push(particle);
      if (edge && Math.random()<.45) edges.push(particle);
    }
  }
  function assemble(t) {
    const fade = smooth(clamp((t-.76)/.24));
    label.style.opacity = String(fade);
    ctx.globalAlpha = (1-fade)*(.56+.44*smooth(clamp(t*2)));
    for (let k=0;k<groups.length;k++) {
      ctx.fillStyle = colors[k];
      for (const p of groups[k]) {
        const u = clamp((t-p.delay)/.52);
        // A curling stream accelerates, overshoots and settles on the glyph.
        const pull = (1-u)**3*(1+3*u-7*u*u);
        const turn = p.offset*4.3+p.lane*t*6;
        const orbit = p.phase + t*7;
        const envelope = 1-p.offset*p.offset;
        const startX = width*(.5+.45*p.offset+.04*Math.cos(orbit)+.08*envelope*Math.cos(turn));
        const startY = height*(.5+envelope*(.20*Math.sin(turn)+p.drift)+.07*Math.sin(orbit));
        const x = p.x + pull*(startX-p.x);
        const y = p.y + pull*(startY-p.y);
        const size = p.size*(.79+.35*u);
        ctx.fillRect(x,y,size,size);
        if (k===2 && p.size>1.49) ctx.fillRect(x-2,y,5,.55);
      }
    }
    ctx.globalAlpha = 1;
  }
  function wave() {
    for (const p of edges) {
      const dx = p.x-px, dy = p.y-py;
      const d = Math.hypot(dx,dy);
      if (d>82) continue;
      const a = ripple*7-d*.055;
      const lift = Math.max(0,Math.sin(a))*(1-d/82)*(1-ripple);
      if (a<0 || lift<.04) continue;
      ctx.globalAlpha = Math.min(.95, lift*2);
      ctx.fillStyle = colors[p.phase>3?1:2];
      ctx.fillRect(p.x+lift*12*Math.cos(p.phase),p.y-lift*(12+10*Math.sin(p.phase)),p.size,p.size);
    }
    ctx.globalAlpha = 1;
  }
  const run = animate(heading, elapsed => {
    ctx.clearRect(0,0,width,height);
    if (time < duration) {
      const before = time;
      time = Math.min(duration, time+elapsed);
      if (before<1240 && time>=1240) wake();
      if (time < duration) assemble(time/duration);
      else label.style.removeProperty('opacity');
      return time < duration;
    }
    ripple = Math.min(1,ripple+elapsed/470);
    if (ripple<1) wave();
    return ripple<1;
  });
  function start() {
    if (reduced.matches || !groups) return;
    time = 0;
    ripple = 1;
    label.style.opacity = '0';
    run();
  }
  function reset() {
    time = duration;
    ripple = 1;
    run(false);
    label.style.removeProperty('opacity');
    ctx.clearRect(0,0,canvas.width,canvas.height);
  }
  reduced.addEventListener('change', () => {
    reset();
    if (!reduced.matches) sample();
  });
  replay.addEventListener('click', () => {
    if (heading.getBoundingClientRect().top<0) heading.scrollIntoView({block:'center'});
    start();
  });
  heading.addEventListener('pointermove', e => {
    if (reduced.matches || !edges || e.pointerType==='touch' || time<duration) return;
    const rect = canvas.getBoundingClientRect();
    px = e.clientX-rect.left;
    py = e.clientY-rect.top;
    if (ripple>.55) ripple = 0;
    run();
  });
  const resize = new ResizeObserver(() => {
    if (!reduced.matches && (width!==canvas.clientWidth || height!==canvas.clientHeight)) sample();
  });
  document.fonts.ready.then(() => {
    resize.observe(heading);
    if (!reduced.matches) sample();
    replay.disabled = false;
    start();
  });
}
