import { saveLocal } from './storage.js';
import { animate, reduced, placeToggle } from '../assets/motion.js';

const control = document.getElementById('ember-companion');
const card = document.getElementById('drop');
const icon = card.querySelector('.upload-icon');
const robot = control.querySelector('.sentinel');
const part = key => robot.querySelector('[data-'+key+']');
const head = part('helmet'), eyes = part('eyes'), body = part('body');
const [left, right] = part('hands').children;
const desk = part('desk'), scan = part('scan'), check = part('check');
const clamp = n => Math.max(0,Math.min(1,n));
const ease = n => n*n*(3-2*n);
const move = (node, transform) => node.setAttribute('transform', transform);
const key = 'cyberlead:ember-paused';
let paused = false;
try { paused = localStorage.getItem(key)==='1'; } catch { /* session only */ }

let phase = 'idle', age = 0, clock = 0, complete = false;
let x = 0, y = 0, size = 1, fromX = 0, fromY = 0, fromSize = 1;
let home, dock, dirty = true, pointer, gazeX=0, gazeY=0;
function measure() {
  // The toggle remains stationary. Only the decorative, click-through SVG flies.
  const rect = control.getBoundingClientRect();
  const style = getComputedStyle(robot);
  const width = parseFloat(style.width);
  home = { x:rect.right-parseFloat(style.right)-width/2, y:rect.bottom-parseFloat(style.bottom)-width/2, width };
  const target = icon.getBoundingClientRect();
  dock = target.width && target.bottom>0 && target.top<innerHeight
    ? { x:target.left+target.width/2-home.x, y:target.top+target.height/2-home.y, scale:62/home.width }
    : null;
  dirty = false;
}
function enter(next) {
  phase = control.dataset.state = next;
  age = 0;
  fromX = x; fromY = y; fromSize = size;
  card.classList.toggle('ember-dock', ['approach','typing','success'].includes(next));
  dirty = true;
}
function pose(work, cheer) {
  const idle = 1-work;
  const bob = Math.sin(clock*2.1)*3.5*idle;
  const tap = Math.sin(clock*24)*work;
  const blink = Math.min(1,.09+Math.abs(clock%4.7-3.7)*13);
  move(body, 'translate(0 '+(bob-3*work-5*cheer)+')');
  move(head, 'rotate('+(Math.sin(clock*1.3)*2*idle+tap*.65-7*cheer)+' 60 60)');
  move(eyes, 'translate('+gazeX+' '+(gazeY+work*3+45*(1-blink))+') scale(1 '+blink+')');
  move(left, 'translate('+(-work*4)+' '+(tap*6-cheer*16)+') rotate('+(-26*work+22*cheer)+' 26 84)');
  move(right, 'translate('+(work*4)+' '+(-tap*6-cheer*16)+') rotate('+(26*work-22*cheer)+' 94 84) translate(94 84) scale(-1 1)');
  if (work || desk.getAttribute('opacity')!=='0') {
    desk.setAttribute('opacity',work);
    move(desk, 'translate(0 '+(18*(1-work))+')');
    move(scan, 'translate(0 '+((1+Math.sin(clock*8))*10)+')');
  }
  if (cheer || check.getAttribute('opacity')!=='0') {
    check.setAttribute('opacity',cheer);
    move(check,'translate(94 28) scale('+(cheer+.16*Math.sin(cheer*Math.PI))+') translate(-94 -28)');
  }
}
function draw(ms) {
  const dt = Math.min(ms,50);
  if (dirty) measure();
  clock += dt/1000;
  age += dt;
  if (!dock && phase!=='idle' && phase!=='return') enter('return');
  if (phase==='approach' && age>=480) enter('typing');
  if (phase==='typing' && age>=700 && complete) enter('success');
  if (phase==='success' && age>=820) enter('return');
  if (phase==='return' && age>=450) enter('idle');
  const active = phase!=='idle' && phase!=='return';
  const travel = phase==='approach' || phase==='return';
  const t = travel ? ease(clamp(age/(active?480:450))) : 1;
  const target = active ? dock : {x:0,y:0,scale:1};
  x = fromX+(target.x-fromX)*t;
  y = fromY+(target.y-fromY)*t - Math.sin(t*Math.PI)*Math.min(55, Math.abs(target.y-fromY)*.17);
  size = fromSize+(target.scale-fromSize)*t;
  if (phase!=='idle' || robot.style.transform) robot.style.transform = phase==='idle' ? '' :
    'translate3d('+x+'px,'+y+'px,0) scale('+size+')';
  const work = phase==='approach' ? ease(clamp((t-.46)/.54)) :
    phase==='typing' ? 1 : phase==='success' ? 1-ease(clamp(age/230)) : 0;
  const cheer = phase==='success' ? Math.min(clamp(age/160),clamp((820-age)/180)) : 0;
  const blend = 1-Math.exp(-dt/95);
  const dx = pointer && !active ? pointer.x-home.x : 0;
  const dy = pointer && !active ? pointer.y-home.y : 0;
  const distance = Math.max(115,Math.hypot(dx,dy));
  gazeX += (dx/distance*4-gazeX)*blend;
  gazeY += (dy/distance*3-gazeY)*blend;
  pose(work,cheer);
}
const run = animate(control,draw);
function reset() {
  enter('idle');
  clock = gazeX = gazeY = x = y = 0;
  size = 1;
  robot.style.transform = '';
  pose(0,0);
  run(!paused && !reduced.matches);
}
function sync() {
  const label = paused ? 'Restore Ember Sentinel' : 'Minimize and pause Ember Sentinel';
  control.setAttribute('aria-label',label);
  control.title = label;
  control.setAttribute('aria-pressed',String(paused));
  reset();
}
control.addEventListener('click', () => {
  paused = !paused;
  try { saveLocal(key,paused?'1':'0'); } catch { /* session only */ }
  sync();
});
reduced.addEventListener('change', sync);
window.addEventListener('pointermove', e => {
  if (paused || e.pointerType==='touch') return;
  const overUI = home && Math.abs(e.clientX-home.x)<85 && Math.abs(e.clientY-home.y)<85 &&
    e.target.closest('select, input, textarea, a, button:not(#ember-companion), summary, label, td');
  control.classList.toggle('reading', Boolean(overUI));
  if (!reduced.matches) pointer = {x:e.clientX,y:e.clientY};
}, {passive:true});
document.addEventListener('pointerleave', () => { pointer=null; control.classList.remove('reading'); });
function invalidate() { dirty = true; }
const resize = new ResizeObserver(invalidate);
for (const element of [control,card,icon]) resize.observe(element);
window.addEventListener('resize',invalidate);
window.addEventListener('scroll',()=>{ if(phase!=='idle') invalidate(); },{passive:true});
window.addEventListener('hashchange',reset);
control.hidden = false;
placeToggle(control, invalidate);
sync();

// No contact data enters this controller. A quick audit can finish before arrival.
export const companion = {
  begin() {
    complete = false;
    if (!paused && !reduced.matches) enter('approach');
  },
  finish() { complete = true; invalidate(); },
  cancel() { if (phase!=='idle') reset(); },
};
