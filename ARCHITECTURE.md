# Application Architecture

## Runtime

Exitflow is a Python desktop application and React browser dashboard. Python owns RouterOS proxying, authorization, local persistence and desktop updates. Vite produces one self-contained `web-dist/index.html`, served by Python and embedded by desktop packaging. Node is required only for development and CI builds.

`index.html` contains metadata, stylesheet links and the React entry. `frontend/src/main.tsx` initializes services and mounts one App root under TanStack Query. `app/App.tsx` owns all nine panels, authentication/status, navigation, loading/retry presentation and global dialogs.

## Frontend Map

| Location | Responsibility |
| --- | --- |
| `app/bootstrap.js` | Registers services and initializes them in dependency order before saved-login activation |
| `app/state/navigation.ts` | Shared active-tab state in Zustand |
| `features/session/` | Authentication, saved login, connection generation and captured RouterOS transport |
| `features/devices/` | Device views, actions, assignment, peer/game/modem paths and client snapshots |
| `features/devices/monitoring/` | WireGuard/client collectors, traffic samples, refresh and polling |
| `features/interfaces/` | Interface views, config parsing/import/editing, peer management, DNS, modem policy, upstream routing and probes |
| `features/relays/` | Catalog views, provisioning, snapshots, session-bound reconciliation and egress policies |
| `features/credentials/` | Secret-safe credential views, usage lookup and peer updates |
| `features/network/` | DHCP/LAN, leases, modem discovery/probing, routing and action snapshots |
| `features/sstp/` | SSTP views, policy, probes and shared tunnel creation |
| `features/server-agents/` | Server registry, connection and provisioning |
| `features/diagnostics/` | React ping/diagnostic dialogs, repairs, probe results and history |
| `features/chr-backup/`, `features/browser-backup/` | Native encrypted router backups and browser backup/restore |
| `features/desktop-update/` | Desktop version, update checks and apply/installer controls |
| `features/navigation/` | Navigation, panel loading/error state and retry |
| `shared/feedback/` | React confirmation promises and toast lifecycle |
| `shared/router/`, `shared/api/` | Router value utilities and common API mechanics |
| `styles/`, `styles.css` | Existing visual styles and Tailwind utilities |

Feature `register(runtime)` modules install cross-feature operations before initialization. Feature `service-startup.js` modules initialize state/services in the order listed by bootstrap. The private runtime holds live state and callbacks; feature-local typed Window contracts expose service operations and snapshots to React. These contracts no longer call implementations in root HTML.

React owns presentation and transient interaction state. Services publish snapshots/events without querying or rewriting panel DOM. Body classes retain application-wide styling. Interface status adapters publish snapshots rather than writing to DOM nodes. TanStack Query owns API-backed React query state; Zustand owns active navigation, while forms/dialogs keep local state.

## Connections and Transactions

Captured connections include base URL, authorization and generation. Feature request services check them before requests and before applying results. Nested network/device/interface operations receive the same explicit connection. No transaction temporarily rebinds shared transport. Cleanup that must restore a temporary router change can remain pinned to the original router.

`network/service.js` composes discovery, LAN, leases, probing, routing and action modules. Interface operations are separated into DNS model/membership/rules/provisioning, modem discovery/selection/egress/reconciliation, config parsing/apply, peer editing and panel snapshots. Relay runtime composes session, state, reconciliation, snapshots and credentials. Saved-login connection activation follows all service initialization.

## Backend and Delivery

- `/dashboard/*` remains the local JSON API; `/proxy/*` remains the RouterOS proxy. Existing `/flags/*` and `/fonts/*` routes remain available.
- Vite proxies these routes to `EXITFLOW_BACKEND_URL`, defaulting to `http://127.0.0.1:8080`, with the backend-required Origin.
- Python prefers `web-dist/index.html`; the source HTML is the Vite entry and requires the development server for its module graph.
- `.github/workflows/mullvad-ping.yml` validates and builds the dashboard in its frontend job. Desktop jobs download that artifact before packaging.
- CI runs Python and production-module JavaScript regressions, TypeScript and ESLint checks, and Chromium tests that import the actual React components. Compiled HTML and packaged dashboard hashes are validated before release publication.
- `packaging/build_desktop.py` embeds the compiled HTML. Release update manifests hash that same HTML; the updater fetches it with the matching assets.
- Local dependency installation, TypeScript compilation, linting, Vite builds and binary builds are disabled for this migration. Lightweight parsing/import/binding checks and mocked startup validate source wiring; browser/RouterOS parity and compilation remain unverified locally.
- A pushed release tag starts asynchronous CI builds and publication. Do not wait for or poll Actions unless requested.
