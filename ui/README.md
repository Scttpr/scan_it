# scanit UI

Static web app for scanit: the infrastructure map, device / flow / external tables and
administration. It talks only to `scanit.v1.QueryService`, `scanit.v1.AdminService`
(Connect RPC) and the plain `/auth/*` endpoints of the server's user API.

React 19 + TypeScript (strict) + Vite, Tailwind CSS v4 with a small set of owned
components (Radix primitives), TanStack Query / Table / Virtual, React Router, Sigma.js v4
with graphology, `@connectrpc/connect-web` + `@bufbuild/protobuf`, Vitest + Testing Library.

Everything runs in the Nix dev shell from the repository root (`nix develop`), or prefix
commands with `nix develop -c bash -c '…'`.

## Run with the mock (no server needed)

```sh
cd ui
pnpm install
pnpm dev:mock            # http://127.0.0.1:51730
```

Sign in as `admin`, `operator` or `viewer` with the password `demo`. The mock is an
in-browser Connect transport (`src/mock/`) serving a deterministic dataset: "Plant Lyon"
(about 260 devices in office, servers, DMZ, guest Wi-Fi, OT supervision and two OT cells
that reuse `192.168.10.0/24`; LLDP / MAC-table links; Modbus, S7, EtherNet/IP flows;
internet destinations; three third-party paths; a review queue of three merge candidates), a
"Stress test" site with 2,000 devices and a 20,000-device one generated on first use. It implements the filter language well enough to demo.

A static demo build: `pnpm build:mock` (output in `dist-mock/`), then
`pnpm exec vite preview --outDir dist-mock`.

## Run against a server

```sh
VITE_SCANIT_API=https://scanit.example.org:8080 pnpm dev   # dev server, cross-origin API
pnpm build                                                  # production build in dist/
```

- `VITE_SCANIT_API` is the base URL of the user API. Leave it unset when the server serves
  the UI itself (same origin), which is the recommended deployment.
- `VITE_SCANIT_MOCK=1` selects the mock. It is read at build time; without it the mock
  code is not part of the bundle.
- The app uses history-based routing (`/map`, `/devices`, `/devices/:id`, `/flows`,
  `/external`, `/remote`, `/coverage`, `/changes`, `/review`, `/admin`, `/help`): the web server must answer unknown paths with `index.html`.
- All requests are sent with `credentials: 'include'`; every RPC and the login / logout
  calls carry `X-Scanit-Csrf: 1`. Nothing secret is kept in web storage (only theme,
  column choices, query history, saved queries and moved map nodes).
- A cross-origin API needs CORS with credentials for the UI origin and the headers
  `Content-Type`, `Connect-Protocol-Version`, `Connect-Timeout-Ms`, `X-Scanit-Csrf`; note
  that a `SameSite=Strict` cookie is only sent when UI and API share the same site.
- The build has no inline scripts, no `eval`, no CDN assets and no web fonts, so a strict
  policy works: `default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;
connect-src 'self'` (`'unsafe-inline'` for styles only: components position themselves
  with `style` attributes; add the API origin to `connect-src` if it differs).

## The map: progressive disclosure

The map opens as an overview: one node per zone, one "Internet" node, one edge per pair of
regions (width = volume; hover for conversation count, top protocols and volume). Click a
zone header (or double-click its node, or "Expand all") to see its devices; edges are then
per device inside expanded zones and still folded towards collapsed ones. Large groups of
same-kind end devices inside an expanded zone are one cluster node until double-clicked.
Devices on a third-party path, and the selected device, are always drawn individually.
The overview comes from `QueryService.GetGraphSummary` (zone-to-zone and zone-to-organisation
rows, cabling counts, third-party conversations unfolded), so its cost does not depend on
the number of devices. Expanding a zone fetches it with GetGraph (`zone:<name>` plus the
filter), cached per zone and merged in (`src/graph/summary.ts`); the zone shows a spinner while
the rest of the map stays usable. A filter with device terms (e.g. `kind:plc`) is drawn from
GetGraph (up to 5,000 nodes) through the client aggregator (`src/graph/aggregate.ts`, the
`GraphAggregator` seam). Protocols guessed from the port are written `name?`, sampled volumes
`≈ 12 MB` (see the legend).

## Pages and conventions

- **Remote access** (`/remote`): every third-party path (vendor, tool, account, entry point,
  devices reached by zone, OT writes) with a session timeline; built from `class:third_party`
  conversations in `src/lib/remoteAccess.ts`. Hops from VPN-assigned addresses join the vendor
  path that carries the same remote-access account.
- **Coverage** (`/coverage`): per zone, who watches it, collection paths, weakly identified and
  seen-from-outside devices, freshness. Sites with 20,000 devices or more are counted on the
  server (totals, provisional, newest observation) and the rest is marked "not computed".
- **Help** (`/help`): every filter key (generated from `src/lib/filter/keys.ts`, the same list
  as autocomplete, with the role limits the server applies: `domain:`, `tool:`, `account:` are
  operator and above), the display conventions, and what each page answers.
- Display conventions, in tables, panels, tooltips, exports and the legend: `modbus` decoded /
  `modbus?` guessed from the port; `≈ 12 MB` sampled; `seen ×12` presence-only agent sightings;
  `W` writes to OT devices; `tool anydesk` established by a log or process / `tool anydesk?`
  hinted by a domain or port; "hidden for your role" where the server withholds data.
- Identity changes (sign-out, expired session, another user or role) drop every cached
  response; query history and saved queries are stored per user subject and history is
  cleared on sign-out.
- Accessibility check: `axe-core` (dev dependency, pinned) is run over every page in both
  themes with a headless browser; see the round-5 report for the procedure.

## Checks

```sh
pnpm typecheck   # tsc --noEmit
pnpm lint        # ESLint + Prettier
pnpm test        # Vitest (jsdom)
pnpm build       # typecheck + production build
```

## Regenerating the API client

Generated TypeScript lives in `src/gen/` and is committed, so building does not need buf.
After a change in `proto/`:

```sh
pnpm gen         # = cd .. && buf generate --template ui/buf.gen.yaml
```

This uses the pinned `protoc-gen-es` from `ui/node_modules/.bin`.

## Structure

```
src/
  main.tsx, App.tsx      entry, routes, session gate (login page when /auth/me says 401)
  index.css              design tokens (CSS variables, light + dark) and Tailwind theme
  gen/                   generated protobuf / Connect descriptors (do not edit)
  api/                   backend selection (HTTP or mock), auth, query hooks, enum labels
  mock/                  demo dataset, mock services, filter evaluation (mock only)
  lib/
    filter/              filter-language tokenizer, key vocabulary, autocomplete
    csv.ts               CSV / JSON export with formula-injection protection
    url.ts, time.ts      view state in the URL, global time window
    storage.ts, theme.ts guarded localStorage, theme following the system
  graph/
    aggregate.ts         GetGraph response -> model at the chosen level of detail (pure;
                         the seam for a future server-side aggregate endpoint)
    model.ts             node / edge model types and helpers
    layout.ts            deterministic zone / Purdue layout
    force.ts, path.ts    optional ForceAtlas2 layout, shortest path (graphology)
    GraphCanvas.tsx      Sigma renderer, zone regions, decorations, interaction
    palette.ts           colours and shapes shared with legend and tables
  components/            query bar, data table, detail panels, shell, UI primitives
  pages/                 Map, Devices, Device, Flows / External, Remote access, Coverage,
                         Review, Admin, Help, Login
  test/                  Vitest setup and render helpers
```

## Conventions

- View state is in the URL (`site`, `win`, `q`, `layers`, `layout`, `z` expanded zones, `c`
  expanded clusters, `o` internet unfolded, `x` expanded organisations, `focus`, `hops`, `sel`,
  `tab`, `sort`, `path`), so any view can be shared as a link.
- The filter string is sent to the server as typed. The client tokenizes it only for
  colouring, hints and autocomplete; only the mock evaluates it.
- Every string from the API is untrusted (it originates from scanned devices) and is only
  rendered as text. ESLint forbids `dangerouslySetInnerHTML` and `innerHTML`.
- Colours carry meaning only together with a second cue (shape, dash pattern, label).
