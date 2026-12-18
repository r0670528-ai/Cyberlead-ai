import test from 'node:test';
import assert from 'node:assert/strict';

test('one shared frame clock, visibility, reduced motion and sleeping jobs', async () => {
  let frame, intersect;
  globalThis.document = new EventTarget();
  const media = new EventTarget();
  globalThis.matchMedia = () => media;
  globalThis.IntersectionObserver = class {
    constructor(callback) { intersect = callback; }
    observe() {}
  };
  globalThis.requestAnimationFrame = callback => {
    assert.equal(frame,undefined,'duplicate RAF');
    frame = callback;
    return 1;
  };
  globalThis.cancelAnimationFrame = () => { frame = undefined; };
  function tick(time) {
    const callback = frame;
    frame = undefined;
    callback(time);
  }
  const {animate} = await import('../assets/motion.js');
  const intro = [], scene = [];
  const play = animate(intro, ms=>{ intro.push(ms); return intro.length<2; });
  const rotate = animate(scene, ms=>scene.push(ms));
  play();
  rotate();
  assert.equal(frame,undefined);
  const show = (target,isIntersecting)=>intersect([{target,isIntersecting}]);
  show(intro,true);
  show(scene,true);
  tick(0);
  tick(8);
  tick(17);
  tick(34);
  assert.deepEqual(intro,[0,17]);
  assert.deepEqual(scene,[0,17,17]);
  show(scene,false);
  assert.equal(frame,undefined);
  show(scene,true);
  tick(5100);
  assert.equal(scene.at(-1),0);
  document.hidden = true;
  document.dispatchEvent(new Event('visibilitychange'));
  assert.equal(frame,undefined);
  document.hidden = false;
  document.dispatchEvent(new Event('visibilitychange'));
  tick(7200);
  assert.equal(scene.at(-1),0);
  media.matches = true;
  media.dispatchEvent(new Event('change'));
  play();
  assert.equal(frame,undefined);
  media.matches = false;
  media.dispatchEvent(new Event('change'));
  tick(8000);
  rotate(false);
  assert.equal(frame,undefined);
});
