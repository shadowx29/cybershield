import { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';

type CameraMode = 'perspective' | 'ortho';

type CameraApi = {
  apply: (mode: CameraMode) => void;
};

/**
 * TypeScript/React port of the three.js "webgl_camera" example, single viewport.
 *
 * Renders the orbiting wireframe spheres + particle field through one active
 * camera — perspective or orthographic — switchable with O / P or the toggle.
 */
export default function ThreeCameras({ background = false }: { background?: boolean }) {
  const hostRef = useRef<HTMLDivElement>(null);
  const apiRef = useRef<CameraApi | null>(null);
  const [mode, setMode] = useState<CameraMode>('perspective');

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;

    const frustumSize = 600;

    let width = host.clientWidth || 1;
    let height = host.clientHeight || 1;
    let aspect = width / height;

    // ---------- scene ----------
    const scene = new THREE.Scene();

    const cameraPerspective = new THREE.PerspectiveCamera(50, aspect, 150, 1000);

    const cameraOrtho = new THREE.OrthographicCamera(
      -0.5 * frustumSize * aspect,
      0.5 * frustumSize * aspect,
      frustumSize / 2,
      frustumSize / -2,
      150,
      1000,
    );

    let activeCamera: THREE.PerspectiveCamera | THREE.OrthographicCamera = cameraPerspective;

    // Counteract the different front orientation of the cameras vs the rig.
    cameraOrtho.rotation.y = Math.PI;
    cameraPerspective.rotation.y = Math.PI;

    const cameraRig = new THREE.Group();
    cameraRig.add(cameraPerspective);
    cameraRig.add(cameraOrtho);
    scene.add(cameraRig);

    // ---------- meshes ----------
    const sphereGeometry = new THREE.SphereGeometry(100, 16, 8);
    const sphereMaterial = new THREE.MeshBasicMaterial({ color: 0xE6EEF5, wireframe: true });
    const mesh = new THREE.Mesh(sphereGeometry, sphereMaterial);
    scene.add(mesh);

    const innerGeometry = new THREE.SphereGeometry(50, 16, 8);
    const innerMaterial = new THREE.MeshBasicMaterial({ color: 0x34D399, wireframe: true });
    const mesh2 = new THREE.Mesh(innerGeometry, innerMaterial);
    mesh2.position.y = 150;
    mesh.add(mesh2);

    const smallGeometry = new THREE.SphereGeometry(5, 16, 8);
    const smallMaterial = new THREE.MeshBasicMaterial({ color: 0x8FA6BD, wireframe: true });
    const mesh3 = new THREE.Mesh(smallGeometry, smallMaterial);
    mesh3.position.z = 150;
    cameraRig.add(mesh3);

    // ---------- star field ----------
    const particleGeometry = new THREE.BufferGeometry();
    const vertices: number[] = [];
    for (let i = 0; i < 10000; i++) {
      vertices.push(THREE.MathUtils.randFloatSpread(2000)); // x
      vertices.push(THREE.MathUtils.randFloatSpread(2000)); // y
      vertices.push(THREE.MathUtils.randFloatSpread(2000)); // z
    }
    particleGeometry.setAttribute('position', new THREE.Float32BufferAttribute(vertices, 3));
    const particleMaterial = new THREE.PointsMaterial({ color: 0x8A9CB0, size: 1.5, sizeAttenuation: true });
    const particles = new THREE.Points(particleGeometry, particleMaterial);
    scene.add(particles);

    // ---------- renderer ----------
    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(width, height, false);
    renderer.setAnimationLoop(render);

    const canvas = renderer.domElement;
    canvas.style.position = 'absolute';
    canvas.style.inset = '0';
    canvas.style.width = '100%';
    canvas.style.height = '100%';
    canvas.style.display = 'block';
    host.appendChild(canvas);

    // ---------- camera switching ----------
    const applyMode = (next: CameraMode) => {
      activeCamera = next === 'ortho' ? cameraOrtho : cameraPerspective;
      setMode(next);
    };
    apiRef.current = { apply: applyMode };

    const onKeyDown = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.isContentEditable)) return;
      if (event.code === 'KeyO') applyMode('ortho');
      else if (event.code === 'KeyP') applyMode('perspective');
    };
    window.addEventListener('keydown', onKeyDown);

    // ---------- resize ----------
    const resize = () => {
      width = host.clientWidth || 1;
      height = host.clientHeight || 1;
      aspect = width / height;

      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      renderer.setSize(width, height, false);

      cameraPerspective.aspect = aspect;
      cameraPerspective.updateProjectionMatrix();

      cameraOrtho.left = -0.5 * frustumSize * aspect;
      cameraOrtho.right = 0.5 * frustumSize * aspect;
      cameraOrtho.top = frustumSize / 2;
      cameraOrtho.bottom = -frustumSize / 2;
      cameraOrtho.updateProjectionMatrix();
    };
    const resizeObserver = new ResizeObserver(resize);
    resizeObserver.observe(host);
    resize();

    // ---------- animation ----------
    function render() {
      const r = Date.now() * 0.0005;

      mesh.position.x = 700 * Math.cos(r);
      mesh.position.z = 700 * Math.sin(r);
      mesh.position.y = 700 * Math.sin(r);

      mesh2.position.x = 70 * Math.cos(2 * r);
      mesh2.position.z = 70 * Math.sin(r);

      if (activeCamera === cameraPerspective) {
        cameraPerspective.fov = 35 + 30 * Math.sin(0.5 * r);
        cameraPerspective.far = mesh.position.length();
        cameraPerspective.updateProjectionMatrix();
      } else {
        cameraOrtho.far = mesh.position.length();
        cameraOrtho.updateProjectionMatrix();
      }

      cameraRig.lookAt(mesh.position);

      // Transparent clear so the scene blends into the hero gradient (no visible panel/box).
      renderer.setClearColor(0x000000, 0);
      renderer.render(scene, activeCamera);
    }

    // ---------- cleanup ----------
    return () => {
      renderer.setAnimationLoop(null);
      resizeObserver.disconnect();
      window.removeEventListener('keydown', onKeyDown);
      apiRef.current = null;

      sphereGeometry.dispose();
      sphereMaterial.dispose();
      innerGeometry.dispose();
      innerMaterial.dispose();
      smallGeometry.dispose();
      smallMaterial.dispose();
      particleGeometry.dispose();
      particleMaterial.dispose();

      renderer.dispose();
      canvas.remove();
    };
  }, []);

  const choose = (next: CameraMode) => apiRef.current?.apply(next);

  return (
    <div className={`relative w-full select-none ${background ? 'h-full' : 'h-[360px] sm:h-[420px] lg:h-[500px]'}`}>
      <div ref={hostRef} className={`absolute inset-0 ${background ? '' : 'camera-fade'}`} aria-hidden="true" />

      {background && <div className="pointer-events-none absolute inset-0 bg-[#04131D]/30" aria-hidden="true" />}

      {!background && (
        <div className="pointer-events-none absolute top-4 left-4 right-4">
          <span className="mono text-[10px] font-bold tracking-[0.14em] text-ink/85 bg-[#04131D]/75 backdrop-blur rounded-md px-2.5 py-1">
            {mode === 'ortho' ? 'ORTHOGRAPHIC CAMERA' : 'PERSPECTIVE CAMERA'}
          </span>
        </div>
      )}

      <div className={`absolute z-10 ${background ? 'bottom-6 right-6' : 'bottom-4 left-1/2 -translate-x-1/2'} flex items-center gap-1 rounded-full bg-[#04131D]/80 backdrop-blur p-1`}>
        <button
          type="button"
          onClick={() => choose('ortho')}
          className={`whitespace-nowrap text-[10px] sm:text-[11px] font-semibold px-2.5 sm:px-3 py-1.5 rounded-full transition-colors ${mode === 'ortho' ? 'bg-primary text-white' : 'text-muted hover:text-ink'}`}
          aria-pressed={mode === 'ortho'}
        >
          O · Orthographic
        </button>
        <button
          type="button"
          onClick={() => choose('perspective')}
          className={`whitespace-nowrap text-[10px] sm:text-[11px] font-semibold px-2.5 sm:px-3 py-1.5 rounded-full transition-colors ${mode === 'perspective' ? 'bg-primary text-white' : 'text-muted hover:text-ink'}`}
          aria-pressed={mode === 'perspective'}
        >
          P · Perspective
        </button>
      </div>
    </div>
  );
}
