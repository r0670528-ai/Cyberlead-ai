import { animate, reduced, placeToggle } from './motion.js';
import { brandIntro } from './intro.js';

  (() => {
    const root = document.getElementById('ember-sentinel-pro');
    const stage = root.querySelector('.stage');
    const canvas = stage.querySelector('canvas');
    const placeholder = stage.querySelector('.fallback');
    const motion = document.querySelector('[data-motion]');
    const turns = [...root.querySelectorAll('[data-turn]')];
    const status = root.querySelector('.motion-status');
    const meter = stage.querySelector('.meter');
    const radar = document.querySelector('.radar');
    let sweep=0, pulse=0;
    animate(radar, ms => {
      sweep = (sweep+ms)%5000;
      radar.style.transform = 'rotate(' + sweep/5000 + 'turn)';
    })();
    brandIntro(() => { if (motion.getAttribute('aria-pressed')!=='false') pulse=1; });

    function unavailable() {
      motion.hidden = true;
      stage.classList.remove('playing');
      canvas.hidden = true;
      placeholder.hidden = false;
      for (const button of [motion, ...turns]) button.disabled = true;
      status.textContent = 'Static preview · WebGL unavailable';
    }

    function init(THREE) {
      const {
        WebGLRenderer, Scene, PerspectiveCamera, Group, Object3D, Vector3, Shape, ExtrudeGeometry, BufferGeometry,
        Float32BufferAttribute, Mesh, InstancedMesh, MeshStandardMaterial, MeshPhysicalMaterial, MeshBasicMaterial,
        CircleGeometry, PlaneGeometry, CylinderGeometry, SphereGeometry, RingGeometry, TorusGeometry, BoxGeometry,
        Line, LineBasicMaterial, LineLoop, GridHelper, Points, PointsMaterial, CanvasTexture, EquirectangularReflectionMapping,
        AdditiveBlending, DoubleSide, HemisphereLight, DirectionalLight, ACESFilmicToneMapping, SRGBColorSpace,
      } = THREE;
      const tau = Math.PI * 2;
      const amber = 0xf59e0b, orange = 0xea580c, lightAmber = 0xffd591;
      const context = canvas.getContext('webgl2', {alpha:true, antialias:true, powerPreference:'default'});
      if (!context) return unavailable();
      const renderer = new WebGLRenderer({ canvas, context, alpha:true, antialias:true });
      renderer.setClearColor(0x000000, 0);
      renderer.toneMapping = ACESFilmicToneMapping;
      renderer.toneMappingExposure = 1.18;
      renderer.outputColorSpace = SRGBColorSpace;
      const scene = new Scene();
      const camera = new PerspectiveCamera(32, 1, .1, 30);
      const clamp = (value, low, high) => Math.min(high, Math.max(low, value));
      const gold = new MeshStandardMaterial({ color:0x946741, metalness:.71, roughness:.28 });
      const graphite = new MeshStandardMaterial({ color:0x37302d, metalness:.68, roughness:.31 });
      const titanium = new MeshStandardMaterial({ color:0x4d4541, metalness:.77, roughness:.24 });
      const inside = new MeshStandardMaterial({ color:0x171311, metalness:.48, roughness:.44 });
      const seam = new MeshStandardMaterial({ color:0x1c1917, metalness:.61, roughness:.25 });
      const glass = new MeshPhysicalMaterial({ color:0x170f0c, metalness:.43, roughness:.14,
        clearcoat:1, clearcoatRoughness:.085, side:DoubleSide });
      const incandescent = new MeshBasicMaterial({ color:lightAmber, toneMapped:false });
      const emit = new MeshBasicMaterial({ color:amber, toneMapped:false });
      const dimmed = new MeshBasicMaterial({ color:orange, toneMapped:false });

      const studio = document.createElement('canvas');
      studio.width = 256;
      studio.height = 128;
      const studioPaint = studio.getContext('2d');
      studioPaint.fillStyle = '#423a35';
      studioPaint.fillRect(0,0,256,128);
      const studioSky = studioPaint.createLinearGradient(0,0,0,125);
      studioSky.addColorStop(0,'#7b7d82');
      studioSky.addColorStop(.48,'#52423b');
      studioSky.addColorStop(1,'#1a120f');
      studioPaint.fillStyle = studioSky;
      studioPaint.fillRect(0,0,256,128);
      studioPaint.fillStyle = '#f2e8db';
      studioPaint.fillRect(20,25,68,18);
      studioPaint.fillStyle = '#bd7847';
      studioPaint.fillRect(178,31,25,42);
      studioPaint.fillStyle = '#a6acb2';
      studioPaint.fillRect(114,11,21,52);
      const environment = new CanvasTexture(studio);
      environment.mapping = EquirectangularReflectionMapping;
      environment.colorSpace = SRGBColorSpace;
      scene.environment = environment;
      scene.environmentIntensity = 1.02;

      scene.add(new HemisphereLight(0xfce6d9,0x342018,1.33));
      function light(color, intensity, x, y, z) {
        const value = new DirectionalLight(color,intensity);
        value.position.set(x,y,z);
        scene.add(value);
      }
      light(0xffe0c2,2.3,1,4,6);
      light(0xff9c49,2.2,4,1,-3);
      light(0xb9d3ee,.72,-4,3,1);

      function place(parent, geometry, material, x=0, y=0, z=0) {
        const mesh = new Mesh(geometry, material);
        mesh.position.set(x,y,z);
        parent.add(mesh);
        return mesh;
      }
      function group(parent, x=0, y=0, z=0) {
        const value = new Group();
        value.position.set(x,y,z);
        parent.add(value);
        return value;
      }
      function roundedShape(w,h,r) {
        const x=w/2, y=h/2;
        const shape = new Shape();
        shape.moveTo(-x+r,-y);
        shape.lineTo(x-r,-y);
        shape.quadraticCurveTo(x,-y,x,-y+r);
        shape.lineTo(x,y-r);
        shape.quadraticCurveTo(x,y,x-r,y);
        shape.lineTo(-x+r,y);
        shape.quadraticCurveTo(-x,y,-x,y-r);
        shape.lineTo(-x,-y+r);
        shape.quadraticCurveTo(-x,-y,-x+r,-y);
        return shape;
      }
      function housing(w,h,d,r,b) {
        const shape = roundedShape(w-2*b,h-2*b,Math.max(.025,r-b*.5));
        const mesh = new ExtrudeGeometry(shape, {
          depth:d-2*b, bevelEnabled:true, bevelSegments:3, steps:1, bevelSize:b, bevelThickness:b, curveSegments:8,
        });
        mesh.translate(0,0,-(d-2*b)/2);
        return mesh;
      }
      function shell(parent, w,h,d,r,b, material, x,y,z) {
        return place(parent,housing(w,h,d,r,b),material,x,y,z);
      }
      function visorGeometry() {
        const outline = roundedShape(2.36,1.18,.29).getPoints(10);
        if (outline[0].distanceToSquared(outline.at(-1)) < 1e-8) outline.pop();
        const positions = [0,0,.153], indices=[];
        const total = outline.length;
        for (const ring of [.22,.45,.68,.85,1]) {
          for (const p of outline) positions.push(p.x*ring,p.y*ring,.153*(1-ring**2));
        }
        for (let j=0;j<total;j++) {
          const next=(j+1)%total;
          indices.push(0,1+j,1+next);
          for (let ring=0;ring<4;ring++) {
            const a=1+ring*total, b=a+total;
            indices.push(a+j,b+j,b+next,a+j,b+next,a+next);
          }
        }
        const geometry = new BufferGeometry();
        geometry.setAttribute('position',new Float32BufferAttribute(positions,3));
        geometry.setIndex(indices);
        geometry.computeVertexNormals();
        return geometry;
      }
      function line(parent, positions, color, opacity=.6, loop=false) {
        const geometry = new BufferGeometry().setFromPoints(positions.map((p)=>new Vector3(...p)));
        const material = new LineBasicMaterial({ color, opacity, transparent:true, toneMapped:false });
        const object = loop ? new LineLoop(geometry,material) : new Line(geometry,material);
        parent.add(object);
        return object;
      }
      function contour(parent,w,h,r,z,color,opacity) {
        const points = roundedShape(w,h,r).getPoints(12).map((p)=>[p.x,p.y,z]);
        return line(parent,points,color,opacity,true);
      }
      const glowCanvas = document.createElement('canvas');
      glowCanvas.width=64; glowCanvas.height=64;
      const glowPaint=glowCanvas.getContext('2d');
      const glowGradient=glowPaint.createRadialGradient(32,32,0,32,32,32);
      glowGradient.addColorStop(0,'rgba(255,255,255,.9)');
      glowGradient.addColorStop(.25,'rgba(255,255,255,.52)');
      glowGradient.addColorStop(.55,'rgba(255,255,255,.16)');
      glowGradient.addColorStop(1,'rgba(255,255,255,0)');
      glowPaint.fillStyle=glowGradient;
      glowPaint.fillRect(0,0,64,64);
      const glowTexture = new CanvasTexture(glowCanvas);
      function glow(parent,x,y,z,size,color,opacity) {
        const material=new MeshBasicMaterial({ color,map:glowTexture,transparent:true,opacity,depthWrite:false,
          blending:AdditiveBlending,toneMapped:false });
        return place(parent,new PlaneGeometry(size,size),material,x,y,z);
      }
      const robot=group(scene);
      const head=group(robot,0,.59,0);
      shell(head,2.74,1.70,1.29,.45,.20,graphite,0,0,0);
      shell(head,2.62,1.59,.18,.39,.068,titanium,0,.015,.612);
      shell(head,2.49,1.47,.146,.37,.057,seam,0,.014,.711);
      shell(head,2.45,1.34,.099,.32,.034,gold,0,.009,.761);
      shell(head,2.39,1.25,.073,.30,.026,inside,0,.012,.797);
      place(head,visorGeometry(),glass,0,.015,.837);
      contour(head,2.40,1.28,.30,.837,amber,.72);
      contour(head,2.63,1.57,.36,.707,0xc28051,.3);
      for (const side of [-1,1]) {
        line(head,[[1.00*side,.62,.69],[1.12*side,.55,.718],[1.18*side,.46,.725]],0xc18c65,.76);
        line(head,[[1.09*side,-.61,.698],[1.15*side,-.52,.717]],orange,.43);
      }

      const eyes=[];
      for (const side of [-1,1]) {
        const eye=group(head,side*.48,.095,1.006);
        const gaze=group(eye);
        place(gaze,new CircleGeometry(.195,32),inside);
        place(gaze,new RingGeometry(.162,.188,40),dimmed,0,0,.003);
        place(gaze,new RingGeometry(.113,.147,40),emit,0,0,.007);
        place(gaze,new RingGeometry(.070,.092,36),incandescent,0,0,.011);
        place(gaze,new CircleGeometry(.055,32),incandescent,0,0,.013);
        place(gaze,new CircleGeometry(.018,20),new MeshBasicMaterial({color:0xfff8dc,toneMapped:false}),-.031,.04,.015);
        const ticks=Array.from({length:12},(_,i)=>{
          const angle=i*tau/12;
          return [Math.cos(angle)*.17,Math.sin(angle)*.17,.012];
        });
        const tickGeo=new SphereGeometry(.008,6,4);
        ticks.forEach(([x,y,z])=>place(gaze,tickGeo,incandescent,x,y,z));
        const halo = glow(gaze,0,0,.012,.66,amber,.70);
        eyes.push({eye,gaze,halo});
      }
      const ledGroup=group(head,0,-.303,.993);
      shell(ledGroup,.63,.109,.024,.055,.009,inside,0,0,0);
      const barGeo=new BoxGeometry(.018,.072,.011);
      const waveform=Array.from({length:11},(_,i)=>place(ledGroup,barGeo,i%3===0?incandescent:emit,(i-5)*.049,0,.02));
      glow(ledGroup,0,0,.026,.35,orange,.29);

      const cylinder=(r,d,n=36)=>new CylinderGeometry(r,r,d,n);
      const earBolt=new CylinderGeometry(.027,.027,.021,6);
      const ventGeo=new BoxGeometry(.069,.010,.035);
      for (const side of [-1,1]) {
        const ear=group(head,side*1.34,.02,-.04);
        ear.rotation.z=-side*Math.PI/2;
        place(ear,cylinder(.43,.29),inside);
        place(ear,cylinder(.385,.25),titanium,0,.114,0);
        place(ear,cylinder(.306,.10),gold,0,.283,0);
        place(ear,cylinder(.277,.094),graphite,0,.326,0);
        place(ear,new TorusGeometry(.277,.010,6,40),emit,0,.377,0).rotation.x=-Math.PI/2;
        place(ear,cylinder(.17,.041),seam,0,.377,0);
        for (let index=0;index<6;index++) {
          const angle=index*tau/6;
          place(ear,earBolt,titanium,Math.cos(angle)*.218,.378,Math.sin(angle)*.218);
        }
        for (let index=0;index<5;index++) place(ear,ventGeo,inside,0,.397,(index-2)*.041);
      }
      const antenna=group(head,.54,.79,-.16);
      place(antenna,cylinder(.165,.15,24),seam);
      place(antenna,cylinder(.040,.37,16),titanium,0,.202,0);
      place(antenna,cylinder(.076,.069,18),gold,0,.373,0);
      const beacon=place(antenna,new SphereGeometry(.085,20,14),incandescent,0,.448,0);
      glow(antenna,0,.448,.079,.50,amber,.83);

      const torso=group(robot,0,-.68,-.075);
      shell(torso,1.16,.67,.82,.23,.11,graphite,0,0,0);
      shell(torso,1.01,.53,.113,.18,.037,titanium,0,.01,.397);
      shell(torso,.92,.46,.069,.16,.025,seam,0,.01,.46);
      place(torso,cylinder(.185,.056,36),gold,0,.011,.499).rotation.x=Math.PI/2;
      place(torso,new TorusGeometry(.129,.018,8,36),emit,0,.011,.539);
      const core=place(torso,new SphereGeometry(.103,20,14),incandescent,0,.011,.548);
      const coreLight=glow(torso,0,.011,.57,.59,amber,.74);
      for (const side of [-1,1]) {
        for(let i=0;i<3;i++) shell(torso,.038,.091,.025,.015,.006,inside,(.29+i*.063)*side,.015,.481);
      }
      const stabilizers=[-1,1].map(side=>{
        const wing=group(robot,side*.93,-.67,-.075);
        shell(wing,.33,.54,.55,.13,.069,titanium,0,0,0);
        shell(wing,.28,.44,.068,.11,.022,seam,0,0,.256);
        shell(wing,.034,.232,.03,.015,.007,emit,0,.014,.30);
        glow(wing,0,-.07,.297,.21,orange,.29);
        return wing;
      });

      const floor=group(scene,0,-1.40,0);
      const grid=new GridHelper(11,34,0x9a6140,0x604329);
      grid.material.transparent=true;
      grid.material.opacity=.22;
      floor.add(grid);
      const groundGlow=glow(floor,0,.02,0,5.7,orange,.36);
      groundGlow.rotation.x=-Math.PI/2;
      for(const radius of [.51,.85,1.14,1.56,2.09,2.58,3.03]) {
        const ring=new MeshBasicMaterial({color:radius===2.58?amber:0xd28247,side:DoubleSide,
          transparent:true,opacity:radius===2.58?.46:.35,depthWrite:false,toneMapped:false});
        place(floor,new RingGeometry(radius-.008,radius+.008,72),ring,0,.037,0).rotation.x=-Math.PI/2;
      }
      const indicator=new MeshBasicMaterial({color:amber,transparent:true,opacity:.62,depthWrite:false,toneMapped:false});
      const radarTicks=new InstancedMesh(new BoxGeometry(.014,.005,.141),indicator,48);
      const tick=new Object3D();
      for(let i=0;i<48;i++) {
        const phi=i*tau/48;
        tick.position.set(Math.cos(phi)*2.71,.045,Math.sin(phi)*2.71);
        tick.rotation.y=Math.PI/2-phi;
        tick.scale.z=i%4===0?1.35:.52;
        tick.updateMatrix();
        radarTicks.setMatrixAt(i,tick.matrix);
      }
      floor.add(radarTicks);
      const scan=group(floor,0,.06,0);
      for(let index=0;index<13;index++) {
        const geometry=new CircleGeometry(2.57,5,index*.052,.056);
        const shine=new MeshBasicMaterial({ color:amber,transparent:true,opacity:.010+index*.007,
          side:DoubleSide,depthWrite:false,blending:AdditiveBlending,toneMapped:false });
        place(scan,geometry,shine).rotation.x=-Math.PI/2;
      }
      const particles=Array.from({length:46},(_,i)=>({angle:i*2.39996,radius:1.05+i%8*.24,phase:i*1.618,rate:.19+i%5*.028}));
      const particlePositions=new Float32Array(particles.length*3);
      const cloudGeometry=new BufferGeometry();
      const cloudAttribute=new Float32BufferAttribute(particlePositions,3);
      cloudGeometry.setAttribute('position',cloudAttribute);
      const cloud=new Points(cloudGeometry,new PointsMaterial({ color:lightAmber,size:.096,map:glowTexture,transparent:true,
        opacity:.80,depthWrite:false,blending:AdditiveBlending,toneMapped:false }));
      cloud.frustumCulled=false;
      scene.add(cloud);
      for(const side of [-1,1]) {
        line(scene,[[side*1.47,.69,.05],[side*1.99,.64,-.09],[side*2.72,.41,-.29]],amber,.27);
        line(scene,[[side*1.26,-.63,.04],[side*1.97,-.77,.20],[side*2.70,-.38,-.09]],orange,.22);
      }

      let time=.68, width=0, height=0;
      let yaw=-.13, targetYaw=-.13, velocity=0, steerX=0, steerY=0, pointerX=0, pointerY=0;
      let playing=!reduced.matches, settle=false, failed=false;

      function draw() {
        if(!width||!height||failed) return;
        const hover=Math.sin(time*2.12)*.092;
        robot.position.set(0,.24+hover,0);
        robot.rotation.y=yaw;
        robot.rotation.z=Math.sin(time*1.56)*.028-velocity*.026;
        head.rotation.y=steerX*.19;
        head.rotation.x=steerY*.12;
        head.rotation.z=Math.sin(time*1.25)*.025;
        antenna.rotation.z=Math.sin(time*2.95)*.095+velocity*.13;
        beacon.scale.setScalar(.94+Math.sin(time*3.1)*.09);
        const blink=time%4.2;
        const lids=(blink>.17)?1:Math.max(.075,Math.abs(blink-.086)/.086);
        for(const {eye,gaze,halo} of eyes) {
          eye.scale.set(1+pulse*.12, Math.max(lids,pulse)*(1+pulse*.18),1);
          halo.scale.setScalar(1+pulse*.9);
          halo.material.opacity=.70+pulse*.3;
          gaze.position.x=steerX*.075;
          gaze.position.y=-steerY*.052;
        }
        waveform.forEach((bar,index)=>{
          const shape=.32+.24*Math.sin(time*6.7-index*.82)+.44*Math.sin(time*4.0+index*.41)**2;
          bar.scale.y=Math.max(.12,shape);
        });
        core.scale.setScalar(.89+Math.sin(time*2.8)*.12+pulse*.46);
        coreLight.scale.setScalar(1+pulse*1.6);
        coreLight.material.opacity=.74+pulse*.26;
        meter.style.setProperty('--scan', .62-.38*Math.cos(time*tau/5.6));
        for(const [index,wing] of stabilizers.entries()) {
          const sign=index===0?-1:1;
          wing.position.y=-.69+Math.sin(time*2.3+index*.55)*.062-sign*velocity*.075;
          wing.rotation.z=sign*.18+velocity*.12;
          wing.rotation.y=steerX*.11;
        }
        scan.rotation.y=-time*.83;
        for(const [index,p] of particles.entries()) {
          const angle=p.angle+time*p.rate;
          cloudAttribute.setXYZ(index,Math.cos(angle)*p.radius,-1.33+(index%13)*.137+Math.sin(time*.67+p.phase)*.2,
            Math.sin(angle)*p.radius);
        }
        cloudAttribute.needsUpdate=true;
        renderer.render(scene,camera);
      }
      let inView = false;
      const visibility = new IntersectionObserver(([entry]) => {
        inView = entry.isIntersecting;
        sync();
      });
      visibility.observe(stage);
      placeToggle(motion);
      function sync() {
        motion.hidden = !inView || reduced.matches || failed;
        motion.textContent=reduced.matches?'Reduced motion':'Pause 3D';
        if(!playing&&!reduced.matches) motion.textContent='Play 3D';
        motion.disabled=reduced.matches||failed;
        motion.setAttribute('aria-pressed',String(playing&&!failed));
      }
      function fit() {
        const bounds=stage.getBoundingClientRect();
        width=bounds.width;height=bounds.height;
        if(!width||!height||failed) return;
        const ratio=width<420?1.25:1.55;
        renderer.setPixelRatio(Math.min(window.devicePixelRatio||1,ratio));
        renderer.setSize(width,height,false);
        camera.aspect=width/height;
        const distance=width<430?9.8:8.8;
        camera.position.set(1.0,2.15,distance);
        camera.lookAt(0,.10,0);
        camera.updateProjectionMatrix();
        draw();
      }
      const run = animate(stage, elapsed => {
        const dt=Math.min(.038,elapsed/1000);
        if(playing) time+=dt;
        velocity+=(targetYaw-yaw)*38*dt;
        velocity*=Math.exp(-8.4*dt);
        yaw+=velocity*dt;
        const blend=1-Math.exp(-8.7*dt);
        steerX+=(pointerX-steerX)*blend;
        steerY+=(pointerY-steerY)*blend;
        if(!playing&&Math.abs(targetYaw-yaw)<.002&&Math.abs(velocity)<.01){yaw=targetYaw;velocity=0;settle=false;}
        draw();
        pulse=Math.max(0,pulse-dt*2.3);
        return playing||settle;
      });
      function schedule() { run(!failed && (playing||settle)); }
      function cancel() { run(false); pulse=0; }
      motion.addEventListener('click',()=>{
        if(reduced.matches||failed) return;
        playing=!playing;
        if(!playing){cancel();settle=false;}
        sync();schedule();
      });
      for(const button of turns) {
        button.disabled=false;
        button.addEventListener('click',()=>{
          targetYaw=clamp(targetYaw+Number(button.dataset.turn)*.48,-1.18,1.18);
          if(reduced.matches){yaw=targetYaw;velocity=0;draw();return;}
          settle=true;schedule();
        });
      }
      stage.addEventListener('pointermove',(event)=>{
        if(!playing||reduced.matches||event.pointerType==='touch'||!width||!height) return;
        const box=stage.getBoundingClientRect();
        pointerX=clamp((event.clientX-box.left)/width*2-1,-1,1);
        pointerY=clamp((event.clientY-box.top)/height*2-1,-1,1);
      });
      function resetGaze(){pointerX=0;pointerY=0;}
      stage.addEventListener('pointerleave',resetGaze);
      stage.addEventListener('pointercancel',resetGaze);
      reduced.addEventListener('change',()=>{
        if(reduced.matches){playing=false;settle=false;cancel();resetGaze();steerX=steerY=0;yaw=targetYaw;velocity=0;draw();}
        else playing=true;
        sync();schedule();
      });
      const resize=new ResizeObserver(fit);
      resize.observe(stage);
      window.addEventListener('pagehide', () => {
        failed=true;cancel();resize.disconnect();visibility.disconnect();
        scene.traverse((object) => {
          object.geometry?.dispose();
          for (const material of [object.material].flat().filter(Boolean)) material.dispose();
        });
        environment.dispose();glowTexture.dispose();
        renderer.dispose();renderer.forceContextLoss();
      }, { once:true });
      window.addEventListener('pageshow', (event) => { if (event.persisted) location.reload(); });
      canvas.addEventListener('webglcontextlost',(event)=>{
        event.preventDefault();failed=true;cancel();unavailable();
      });
      fit();
      placeholder.hidden=true;
      status.textContent=matchMedia('(pointer: coarse)').matches ? 'Use the buttons to turn Ember' : 'Move your cursor over Ember';
      sync();schedule();
    }
    import('./vendor/three-0.179.1/three.module.min.js').then(init).catch(unavailable);
  })();
