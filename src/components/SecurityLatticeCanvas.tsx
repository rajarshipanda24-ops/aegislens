import { useEffect, useRef } from 'react';
import * as THREE from 'three';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import type { RiskVerdict } from '../types/forensics';

interface SecurityLatticeCanvasProps {
  activeVerdict: RiskVerdict | null;
  isScanning: boolean;
}

const VERDICT_COLORS: Record<RiskVerdict | 'idle', number> = {
  idle: 0x38bdf8,
  Safe: 0x10b981,
  Suspicious: 0xf59e0b,
  Malicious: 0xef4444,
};

const _targetColor = new THREE.Color();
const _currentColor = new THREE.Color(VERDICT_COLORS.idle);

function detectSoftwareWebGL(): boolean {
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl2') || canvas.getContext('webgl');
    if (!gl) return true;
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
    const gpu = String(gl.getParameter(param) || '');
    gl.getExtension('WEBGL_lose_context')?.loseContext();
    return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
  } catch {
    return true;
  }
}

export default function SecurityLatticeCanvas({
  activeVerdict,
  isScanning,
}: SecurityLatticeCanvasProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const stateRef = useRef({
    verdict: activeVerdict,
    isScanning,
    pointerX: 0,
    pointerY: 0,
  });

  useEffect(() => {
    stateRef.current.verdict = activeVerdict;
    stateRef.current.isScanning = isScanning;
  }, [activeVerdict, isScanning]);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    const isSoftwareGl = detectSoftwareWebGL();

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: !isSoftwareGl,
        alpha: true,
        powerPreference: 'high-performance',
      });
    } catch {
      return;
    }

    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.05;
    renderer.setPixelRatio(
      isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, 2)
    );
    renderer.setSize(window.innerWidth, window.innerHeight);
    renderer.domElement.style.display = 'block';
    renderer.domElement.style.width = '100%';
    renderer.domElement.style.height = '100%';
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x070b14);
    scene.fog = new THREE.FogExp2(0x070b14, 0.042);

    const pmremGenerator = new THREE.PMREMGenerator(renderer);
    const envTarget = pmremGenerator.fromScene(new RoomEnvironment(), 0.04);
    scene.environment = envTarget.texture;
    pmremGenerator.dispose();

    const camera = new THREE.PerspectiveCamera(
      48,
      window.innerWidth / Math.max(1, window.innerHeight),
      0.1,
      100
    );
    camera.position.set(0, 0.8, 13.5);
    camera.lookAt(0, 0, 0);

    // Three-point studio lighting with warm/cool contrast
    const hemiLight = new THREE.HemisphereLight(0x7dd3fc, 0x0f172a, 0.75);
    scene.add(hemiLight);

    const keyLight = new THREE.DirectionalLight(0xf8fafc, 1.4);
    keyLight.position.set(6, 9, 8);
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x38bdf8, 1.1);
    rimLight.position.set(-7, -4, -6);
    scene.add(rimLight);

    // Composite multi-part Security Lattice Group
    const latticeRoot = new THREE.Group();
    latticeRoot.position.set(2.8, 0.1, 0);
    scene.add(latticeRoot);

    // 1. Primary Core Polyhedron (machined dark titanium)
    const coreGeo = new THREE.IcosahedronGeometry(1.75, 1);
    const coreMat = new THREE.MeshStandardMaterial({
      color: 0x0f172a,
      metalness: 0.88,
      roughness: 0.28,
      flatShading: true,
    });
    const coreMesh = new THREE.Mesh(coreGeo, coreMat);
    latticeRoot.add(coreMesh);

    // 2. Wireframe Lattice Cage
    const cageGeo = new THREE.EdgesGeometry(new THREE.IcosahedronGeometry(2.35, 1), 1);
    const cageMat = new THREE.LineBasicMaterial({
      color: VERDICT_COLORS.idle,
      transparent: true,
      opacity: 0.52,
    });
    const cageLines = new THREE.LineSegments(cageGeo, cageMat);
    latticeRoot.add(cageLines);

    // 3. Outer Geodesic Perimeter Cage
    const outerGeo = new THREE.EdgesGeometry(new THREE.IcosahedronGeometry(3.85, 1), 1);
    const outerMat = new THREE.LineBasicMaterial({
      color: 0x334155,
      transparent: true,
      opacity: 0.4,
    });
    const outerLines = new THREE.LineSegments(outerGeo, outerMat);
    latticeRoot.add(outerLines);

    // 4. Orbital Gimbal Rings (varied roughness/metalness)
    const ringGeoPrimary = new THREE.TorusGeometry(3.05, 0.032, 12, 72);
    const ringMatPrimary = new THREE.MeshStandardMaterial({
      color: VERDICT_COLORS.idle,
      emissive: VERDICT_COLORS.idle,
      emissiveIntensity: 0.35,
      metalness: 0.82,
      roughness: 0.18,
    });
    const ringPrimary = new THREE.Mesh(ringGeoPrimary, ringMatPrimary);
    ringPrimary.rotation.x = Math.PI * 0.34;
    latticeRoot.add(ringPrimary);

    const ringGeoSecondary = new THREE.TorusGeometry(4.4, 0.024, 10, 84);
    const ringMatSecondary = new THREE.MeshStandardMaterial({
      color: 0x475569,
      metalness: 0.65,
      roughness: 0.52,
    });
    const ringSecondary = new THREE.Mesh(ringGeoSecondary, ringMatSecondary);
    ringSecondary.rotation.y = Math.PI * 0.28;
    ringSecondary.rotation.x = -Math.PI * 0.2;
    latticeRoot.add(ringSecondary);

    // 5. Instanced Perimeter Telemetry Nodes (48 octahedral nodes)
    const nodeCount = 48;
    const nodeGeo = new THREE.OctahedronGeometry(0.11, 0);
    const nodeMat = new THREE.MeshStandardMaterial({
      color: 0xe2e8f0,
      emissive: VERDICT_COLORS.idle,
      emissiveIntensity: 0.45,
      metalness: 0.75,
      roughness: 0.22,
    });
    const instancedNodes = new THREE.InstancedMesh(nodeGeo, nodeMat, nodeCount);
    const dummy = new THREE.Object3D();
    const goldenAngle = Math.PI * (3 - Math.sqrt(5));
    for (let i = 0; i < nodeCount; i++) {
      const y = 1 - (i / (nodeCount - 1)) * 2;
      const radiusAtY = Math.sqrt(Math.max(0, 1 - y * y));
      const theta = goldenAngle * i;
      const r = 4.9 + (i % 3) * 0.45;
      dummy.position.set(
        Math.cos(theta) * radiusAtY * r,
        y * r * 0.85,
        Math.sin(theta) * radiusAtY * r
      );
      dummy.rotation.set(i * 0.4, i * 0.7, 0);
      const scale = 0.75 + (i % 4) * 0.2;
      dummy.scale.setScalar(scale);
      dummy.updateMatrix();
      instancedNodes.setMatrixAt(i, dummy.matrix);
    }
    instancedNodes.instanceMatrix.needsUpdate = true;
    instancedNodes.computeBoundingSphere();
    latticeRoot.add(instancedNodes);

    if (!isSoftwareGl) {
      renderer.compile(scene, camera);
    }

    let frameId = 0;
    let disposed = false;
    let lastTime = performance.now();

    const handlePointerMove = (e: PointerEvent) => {
      const nx = (e.clientX / Math.max(1, window.innerWidth)) * 2 - 1;
      const ny = (e.clientY / Math.max(1, window.innerHeight)) * 2 - 1;
      stateRef.current.pointerX = nx;
      stateRef.current.pointerY = ny;
    };

    const handleResize = () => {
      if (disposed) return;
      const w = window.innerWidth;
      const h = Math.max(1, window.innerHeight);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
      renderer.setPixelRatio(
        isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, 2)
      );
      latticeRoot.position.x = w < 1024 ? 0 : 2.8;
    };

    const handleContextLost = (e: Event) => {
      e.preventDefault();
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
    };

    window.addEventListener('pointermove', handlePointerMove, { passive: true });
    window.addEventListener('resize', handleResize);
    renderer.domElement.addEventListener('webglcontextlost', handleContextLost);
    handleResize();

    function afterDraw(cb: () => void) {
      if (disposed) return;
      const gl = renderer.getContext() as WebGL2RenderingContext;
      if (!gl || typeof gl.fenceSync !== 'function') {
        frameId = window.setTimeout(cb, 80);
        return;
      }
      const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
      gl.flush();
      const poll = () => {
        if (disposed) return;
        const status = sync ? gl.getSyncParameter(sync, gl.SYNC_STATUS) : gl.SIGNALED;
        if (status === gl.UNSIGNALED) {
          frameId = window.setTimeout(poll, 8);
        } else {
          if (sync) gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 80);
        }
      };
      frameId = window.setTimeout(poll, 8);
    }

    function renderFrame() {
      if (disposed) return;
      const now = performance.now();
      const delta = Math.min((now - lastTime) / 1000, 0.1);
      lastTime = now;
      const { verdict, isScanning: scanning, pointerX, pointerY } = stateRef.current;

      const targetHex = verdict ? VERDICT_COLORS[verdict] : VERDICT_COLORS.idle;
      _targetColor.setHex(targetHex);
      _currentColor.lerp(_targetColor, 1 - Math.exp(-4.5 * delta));

      cageMat.color.copy(_currentColor);
      ringMatPrimary.color.copy(_currentColor);
      ringMatPrimary.emissive.copy(_currentColor);
      nodeMat.emissive.copy(_currentColor);
      rimLight.color.copy(_currentColor);

      const spinRate = scanning ? 0.55 : 0.14;
      coreMesh.rotation.y += delta * spinRate;
      coreMesh.rotation.x += delta * spinRate * 0.45;
      cageLines.rotation.y -= delta * spinRate * 0.7;
      outerLines.rotation.y += delta * spinRate * 0.35;
      ringPrimary.rotation.z += delta * spinRate * 0.85;
      ringSecondary.rotation.z -= delta * spinRate * 0.5;
      instancedNodes.rotation.y += delta * spinRate * 0.25;

      latticeRoot.rotation.x = THREE.MathUtils.damp(
        latticeRoot.rotation.x,
        pointerY * 0.18,
        3.5,
        delta
      );
      latticeRoot.rotation.y = THREE.MathUtils.damp(
        latticeRoot.rotation.y,
        pointerX * 0.22,
        3.5,
        delta
      );

      renderer.render(scene, camera);

      if (!prefersReducedMotion) {
        if (isSoftwareGl) {
          afterDraw(renderFrame);
        } else {
          frameId = requestAnimationFrame(renderFrame);
        }
      }
    }

    renderFrame();

    return () => {
      disposed = true;
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
      window.removeEventListener('pointermove', handlePointerMove);
      window.removeEventListener('resize', handleResize);
      renderer.domElement.removeEventListener('webglcontextlost', handleContextLost);

      coreGeo.dispose();
      coreMat.dispose();
      cageGeo.dispose();
      cageMat.dispose();
      outerGeo.dispose();
      outerMat.dispose();
      ringGeoPrimary.dispose();
      ringMatPrimary.dispose();
      ringGeoSecondary.dispose();
      ringMatSecondary.dispose();
      nodeGeo.dispose();
      nodeMat.dispose();
      envTarget.dispose();
      renderer.dispose();

      if (renderer.domElement.parentElement === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, []);

  return (
    <div
      ref={mountRef}
      data-testid="security-lattice-canvas"
      aria-hidden="true"
      className="fixed inset-0 z-0 pointer-events-none opacity-85"
    />
  );
}
