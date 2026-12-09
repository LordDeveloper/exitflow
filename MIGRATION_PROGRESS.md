# Frontend Migration Progress

## Completed Source Migration

- React 19, TypeScript, Vite, Tailwind, TanStack Query and Zustand foundation.
- One React App root owns all nine panels, authentication/header/status, navigation, loading/retry states, monitoring controls and global dialogs.
- Devices, relays, credentials, WireGuard interfaces, SSTP, server agents, DHCP/LAN, modems and backup views render through React. React owns forms, selection, action state, confirmations, toasts, keyboard behavior and dialog cleanup.
- Feature services own session transport, discovery/polling, traffic samples, device routing/actions, interface DNS/configuration/modem policies, relay reconciliation, credential updates, diagnostics and backup operations.
- `index.html` is a minimal React/Vite entry document. `main.tsx` initializes services before mounting React. Focused feature modules replace the inline application; no JavaScript module exceeds 500 lines.
- Removed duplicate declarations and superseded relay/credential bridges. Saved-login auto-connect starts after service initialization. Backup sessions include generation guards, and smart modem policy writes/rollback propagate the captured connection.
- Existing visual styles moved into frontend stylesheets. Feature-local typed Window contracts expose services and snapshots to React without inline HTML implementations.
- GitHub Actions validates/builds the dashboard once and passes its single-file artifact to desktop packaging and update publication.

## Validation

- Lightweight source checks parse 98 JavaScript modules, resolve relative imports and runtime bindings, and exercise mocked dashboard startup.
- Earlier focused checks covered captured-session routing transactions and source ownership. These do not establish browser or real-RouterOS parity.
- No local installations, downloads, TypeScript compilation, lint execution, bundling or binary builds were performed during completion, as instructed.
- TypeScript, ESLint, production bundling and packaging remain delegated to GitHub Actions. Successful compilation, runtime parity and release asset publication must not be claimed without evidence.
- Delivery CI restores SSTP, CA import, provisioning retry, deletion ordering and DNS regressions against production modules. Chromium exercises the actual React interface cards, peer fields, keyboard navigation and SSTP editor. Packaging verifies the shared compiled dashboard against the bundled HTML and update manifest.
- Delivery preparation used source inspection and Git checks only; automated validation and builds await GitHub Actions after push.

## Architecture Decisions

- The dashboard remains a single-page tab interface; path-based routing is unnecessary for the existing behavior.
- Python retains proxying, authorization, local persistence and desktop updates. End users need no Node installation.
- Cross-feature services share a private runtime object and explicit connection arguments. They do not rebind ambient transport for transactions.
- Release publication and binary building run asynchronously after the version tag is pushed; do not poll Actions unless requested.
