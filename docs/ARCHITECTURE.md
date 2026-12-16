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
| `features/desktop-update/` | Automatic version checks, profile-menu update controls, version/notice beside the account button and download progress |
| `features/navigation/` | Navigation, panel loading/error state and retry |
| `features/theme/` | Light/dark selection, browser preference, cross-window synchronization and reset |
| `shared/feedback/` | React confirmation promises and toast lifecycle |
| `shared/router/`, `shared/api/` | Router value utilities and common API mechanics |
| `styles/`, `styles.css` | Existing visual styles and Tailwind utilities |

`styles/theme.css` supplies the light palette and semantic component colors. The HTML head applies the saved theme before styles load; `features/theme/theme.ts` owns updates and factory reset. `ThemeToggle` remains available in the session header before login.

Feature `register(runtime)` modules install cross-feature operations before initialization. Feature `service-startup.js` modules initialize state/services in the order listed by bootstrap. The private runtime holds live state and callbacks; feature-local typed Window contracts expose service operations and snapshots to React. These contracts no longer call implementations in root HTML.

React owns presentation and transient interaction state. Services publish snapshots/events without querying or rewriting panel DOM. Body classes retain application-wide styling. Interface status adapters publish snapshots rather than writing to DOM nodes. TanStack Query owns API-backed React query state; Zustand owns active navigation, while forms/dialogs keep local state.

## Connections and Transactions

Captured connections include base URL, authorization and generation. Feature request services check them before requests and before applying results. Nested network/device/interface operations receive the same explicit connection. No transaction temporarily rebinds shared transport. Cleanup that must restore a temporary router change can remain pinned to the original router.

`network/service.js` composes discovery, LAN, leases, probing, routing and action modules. Interface operations are separated into DNS model/membership/rules/provisioning, modem discovery/selection/egress/reconciliation, config parsing/apply/export, peer editing and panel snapshots. `features/interfaces/config-export.js` reads current session-bound RouterOS settings only on demand; `download.ts` saves the resulting WireGuard file for interface, managed peer and installed relay cards. `InterfaceQrButton.tsx` renders the same configuration as a browser-generated QR in a modal, clearing its state on close, navigation or router changes. Relay runtime composes session, state, reconciliation, snapshots and credentials. Saved-login connection activation follows all service initialization.

## Backend and Delivery

- `agent/http_service.py` authenticates HTTPS requests and keeps the existing synchronous result contract; optional asynchronous responses expose `/api/operations/{id}` for progress/cancellation. `agent/operations.py` bounds read workers, serializes mutations, applies queue/execution deadlines, persists lifecycle records in private `operations.sqlite3`, and reconciles interrupted work on restart. Authenticated `/health` reports event-loop lag, workers, queue, resource usage and overdue execution without provisioning locks.
- `agent/execution.py` propagates operation deadlines and cancellation to process groups. SQLite transactions protect metadata, the API dispatches mutations through its existing worker queue, and WireGuard optimization commits each firewall table with a native xtables transaction.
- Managed WireGuard parent nodes own interface-wide MSS/QUIC settings; `agent/wg_optimization.py` integrates the bundled `agent/scripts/wg-optimize.sh` with live updates and the actual interface lifecycle. Installation and Agent startup refresh `/etc/exitflow/optimize.sh`. The managed WireGuard configuration calls the helper with `%i` in `PostUp` and `PostDown`. Missing persisted settings preserve existing behavior; capability negotiation prevents older Agents silently accepting new settings. Dashboard controls live in `features/server-agents/NetworkOptimizationFields.tsx`.
- `/dashboard/*` remains the local JSON API; `/proxy/*` remains the RouterOS proxy. Existing `/flags/*` and `/fonts/*` routes remain available.
- Vite proxies these routes to `EXITFLOW_BACKEND_URL`, defaulting to `http://127.0.0.1:8080`, with the backend-required Origin.
- Python prefers `web-dist/index.html`; the source HTML is the Vite entry and requires the development server for its module graph.
- `.github/workflows/mullvad-ping.yml` validates main pushes and pull requests; version tags assemble releases without forcing compilation. `packaging/build_inputs.py` assigns target-specific identities to dashboard, backend, agent, ping, native Windows shell, installers, updates and metadata. Full-build dispatch forces compilation; cold-cache dispatch bypasses dependency caches and component reuse.
- `packaging/component_artifacts.py` verifies exact identities, targets, sizes and SHA-256 hashes before skipping build runners. Only successful first-party main-ancestor workflows supply reusable artifacts. `exitflow-components.json` and component archives persist with each release, independently of Actions retention. Missing or invalid artifacts rebuild their own component. Release publication verifies a complete draft before making it public.
- Runtime compilation excludes release-specific data. Installer packaging overlays the current dashboard, assets, version and runtime-v2 manifest onto verified runtime archives and performs fresh-install smoke tests. Frontend CI only builds the dashboard/update; production regenerates necessary current installers while reusing unchanged runtimes and native shells.
- Agents report their actual component version through `exitflow-agent.json`; unchanged binaries retain that version across application releases. The transition release embeds its release-tag version so existing agents can install the updated updater. Legacy agents that skip the transition must use the existing installation script once before independent-version updates.
- CI runs Python and production-module JavaScript regressions, TypeScript and ESLint checks, and Chromium tests that import the actual React components. Compiled HTML and packaged dashboard hashes are validated before release publication.
- `packaging/build_desktop.py` embeds the compiled HTML. Release update manifests hash that same HTML; the updater fetches it with the matching assets.
- `src/desktop_update.py` stages compatible changed files, verifies their sizes and SHA-256 values, reuses unchanged assets, and atomically switches snapshots. A healthy mounted dashboard confirms its version; an unconfirmed update rolls back on the next process start. The previous valid snapshot remains available for explicit rollback.
- `src/desktop_installer.py` downloads installers in background jobs and exposes byte progress without serving partial files. Windows installation requires an explicit action and a verified GitHub SHA-256 digest. The Windows backend requests installation through its native parent's stdout channel; the parent starts Inno Setup, closes the dashboard, and the installer relaunches it. Other platforms retain manual package saving.
- `packaging/update_manifest.py` separates the runtime compatibility contract from dashboard assets and CI configuration. Backend changes require an explicit installer upgrade; compatible dashboard changes download the changed HTML and assets. The single-file Vite boundary means a React edit transfers the compiled HTML bundle, not an individual component. GitHub HTTPS and available release-asset digests establish the distribution trust boundary; manifests do not have independent publisher signatures.
- `packaging/validate_update.py` validates all staged payload hashes and exercises compatible-package updates, reuse, restart confirmation, and rollback using the actual compiled HTML. These checks simulate installation and transport; live RouterOS packet routing requires a router test environment.
- Untagged CI builds validate installers and update artifacts without publication. Production publication remains gated by a release tag.
