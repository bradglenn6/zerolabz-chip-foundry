import * as THREE from 'three';
import * as xb from 'xrblocks';

/**
 * ZeroLabz Chip Foundry — XR Blocks Spatial Software Chip Scene
 * Runs in Chrome Desktop Simulator (WASD + right-drag + left-click) and on
 * Android XR headsets (pinch/controller select to rotate ML-KEM epoch & explode layers).
 */
class ZeroLabzChipXR extends xb.Script {
  init() {
    this.epoch = 1;
    this.exploded = false;
    this.spinBoost = 0;

    this.add(new THREE.HemisphereLight(0xe0f2fe, 0x0f172a, 2.4));
    const key = new THREE.DirectionalLight(0xffffff, 1.4);
    key.position.set(2, 4, 3);
    this.add(key);

    this.chipRoot = new THREE.Group();
    this.chipRoot.position.set(0, xb.user.height - 0.35, -xb.user.objectDistance);
    this.chipRoot.scale.setScalar(0.14);
    this.add(this.chipRoot);

    // Layer 0: Hardened Host Shell Substrate
    this.substrate = new THREE.Mesh(
      new THREE.BoxGeometry(6.4, 0.36, 6.4),
      new THREE.MeshStandardMaterial({ color: 0x0f172a, metalness: 0.7, roughness: 0.3 })
    );
    this.chipRoot.add(this.substrate);

    // Layer 1: 65,536-Slot SPSC Ring Bus
    this.ringGroup = new THREE.Group();
    this.ringGroup.position.y = 0.3;
    const ring = new THREE.Mesh(
      new THREE.TorusGeometry(2.4, 0.11, 16, 64),
      new THREE.MeshStandardMaterial({ color: 0x0ea5e9, emissive: 0x0284c7, emissiveIntensity: 0.6 })
    );
    ring.rotation.x = Math.PI / 2;
    this.ringGroup.add(ring);
    this.chipRoot.add(this.ringGroup);

    // Layer 2: Swappable @zerolabz/wire + @zerolabz/lattice-core Dies
    this.coresGroup = new THREE.Group();
    this.coresGroup.position.y = 0.6;
    const wireDie = new THREE.Mesh(
      new THREE.BoxGeometry(1.7, 0.42, 2.2),
      new THREE.MeshStandardMaterial({ color: 0x06b6d4, emissive: 0x0891b2, emissiveIntensity: 0.4 })
    );
    wireDie.position.x = -1.0;
    const latticeDie = new THREE.Mesh(
      new THREE.BoxGeometry(1.7, 0.42, 2.2),
      new THREE.MeshStandardMaterial({ color: 0x10b981, emissive: 0x059669, emissiveIntensity: 0.4 })
    );
    latticeDie.position.x = 1.0;
    this.coresGroup.add(wireDie, latticeDie);
    this.chipRoot.add(this.coresGroup);

    // Layer 3: Isolated mlock Secret Vault (ML-KEM-512 EpochKeyManager)
    this.vaultGroup = new THREE.Group();
    this.vaultGroup.position.y = 1.5;
    this.vaultCrystal = new THREE.Mesh(
      new THREE.OctahedronGeometry(0.6, 0),
      new THREE.MeshStandardMaterial({ color: 0xf59e0b, emissive: 0xd97706, emissiveIntensity: 0.7 })
    );
    const cage = new THREE.LineSegments(
      new THREE.EdgesGeometry(new THREE.BoxGeometry(1.6, 1.0, 1.6)),
      new THREE.LineBasicMaterial({ color: 0xfbbf24 })
    );
    this.vaultGroup.add(this.vaultCrystal, cage);
    this.chipRoot.add(this.vaultGroup);
  }

  update() {
    const dt = Math.min(xb.getDeltaTime ? xb.getDeltaTime() : 0.016, 0.05);
    this.spinBoost = Math.max(0, this.spinBoost - dt * 3.0);
    this.vaultCrystal.rotation.y += dt * (0.8 + this.spinBoost * 4.0);
    this.chipRoot.rotation.y += dt * 0.15;

    const targetRing = this.exploded ? 0.9 : 0.3;
    const targetCores = this.exploded ? 1.8 : 0.6;
    const targetVault = this.exploded ? 3.2 : 1.5;
    this.ringGroup.position.y += (targetRing - this.ringGroup.position.y) * 0.1;
    this.coresGroup.position.y += (targetCores - this.coresGroup.position.y) * 0.1;
    this.vaultGroup.position.y += (targetVault - this.vaultGroup.position.y) * 0.1;
  }

  onSelectEnd() {
    // Pinch in XR or click in desktop simulator: toggle exploded die layers & rotate ML-KEM epoch
    this.exploded = !this.exploded;
    this.epoch += 1;
    this.spinBoost = 2.5;
    console.log(`[ZeroLabzChipXR] exploded=${this.exploded} active_epoch=${this.epoch}`);
  }
}

document.addEventListener('DOMContentLoaded', () => {
  xb.add(new ZeroLabzChipXR());
  xb.init(new xb.Options());
});
