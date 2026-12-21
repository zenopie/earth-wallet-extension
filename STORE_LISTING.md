# Earth Wallet — Chrome Web Store Listing Kit

Build & package upload zip: `npm run build && (cd dist && zip -r ../earth-wallet-extension-earth3.zip .)`  
Store assets folder: `store-assets/`

---

## 1. Store Listing Tab

- **Item Name:** `Earth Wallet`
- **Short Description (132 chars max):**
  `Private-by-default wallet for Earth Network (earth-3). Shielded ERTH, ANML, viewing keys, local ZK proofs, swaps, and governance.`
- **Detailed Description:**
  ```
  Earth Wallet is the official non-custodial browser wallet for Earth Network (earth-3).

  Features:
  • Private by default — hold and send shielded ERTH and ANML (erthz1…) alongside public ERTH (earth1…).
  • Local zero-knowledge proofs — every shielded transfer, swap, ANML claim, Caretaker allocation, and Human Assembly vote is proven locally in WebAssembly using UltraHonk. Your recovery phrase never leaves your device.
  • Seamless mobile compatibility — import the exact same 12-word recovery phrase from Earth Wallet on iOS or Android to access the same public and shielded accounts.
  • Web App & dApp support — exposes window.earth so you can connect directly to erth.network and Earth ecosystem apps with explicit per-transaction approval popups.
  • Encrypted local vault — recovery phrases are encrypted at rest with PBKDF2-SHA256 + AES-GCM-256 and locked behind your password.
  • Open architecture — zero tracking, zero analytics, direct client-to-chain communication.
  ```
- **Category:** `Tools` (or `Productivity`)
- **Language:** `English`
- **Store Icon:** `public/icons/icon128.png` (128×128)
- **Screenshots (1280×800):**
  1. `store-assets/screenshot-1-wallet.png`
  2. `store-assets/screenshot-2-swap.png`
  3. `store-assets/screenshot-3-webapp.png`
- **Small Promo Tile (440×280):** `store-assets/promo-440x280.png`
- **Official URL:** `https://erth.network`
- **Homepage URL:** `https://erth.network/wallet`
- **Support URL:** `https://docs.erth.network`

---

## 2. Privacy Tab

- **Single Purpose Description:**
  `Non-custodial cryptocurrency wallet and local zero-knowledge prover for the Earth Network (earth-3), enabling users to manage public and shielded balances and approve transactions on Earth web applications.`

- **Permission Justifications:**
  - **`storage`:** `Stores the user's AES-GCM-256 encrypted recovery vault, synced shielded note cache, connected site origins, and custom node URLs locally in the browser.`
  - **`offscreen`:** `Hosts a dedicated offscreen document to run local Barretenberg/Noir WebAssembly zero-knowledge UltraHonk proofs reliably without blocking or timing out the Manifest V3 service worker.`
  - **`Host permissions (lcd.erth.network, rpc.erth.network, api.erth.network, localhost)`:** `Queries live Earth Network chain state, syncs encrypted shielded note commitments from the privacy indexer, and broadcasts user-approved transactions.`
  - **`Content scripts (https://*/*)`:** `Injects the read-only window.earth dApp provider API so Earth Network web applications can detect Earth Wallet and request explicit user approval in the extension popup.`
  - **Remote code:** `No, I am not using remote code.` (All JavaScript, Noir circuit manifests, and Barretenberg WASM are bundled inside the extension package.)

- **Data Usage Certification:**
  - Check **No user data is collected or transmitted** (all keys, decryption, and ZK proof generation happen strictly locally on the user's device).
- **Privacy Policy URL:** `https://erth.network/privacy-policy`

---

## 3. Test Instructions (For Chrome Web Store Reviewers)

```
1. Click the Earth Wallet toolbar icon to open the popup.
2. Click "Create New Wallet", enter any 6+ character vault password, and save/continue past the recovery phrase screen.
3. View both your Shielded (erthz1...) and Public (earth1...) addresses under "Receive", and inspect the Assets, Activity, and Settings tabs.
4. Visit https://erth.network/wallet (or any HTTPS page) and click "Connect Wallet" to test the window.earth dApp approval popup flow.
No real funds or external account credentials are required to test the UI and approval flow.
```
