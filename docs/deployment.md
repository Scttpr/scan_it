# Deployment

How the pieces are installed and hardened.

> **Status.** scanit is pre-alpha and has no release. The files under
> `deploy/` were exercised against the real binaries on one development
> machine: both container images were built and run, the compose stack was
> started with its healthcheck, the collector image was enrolled against it
> with the CA fingerprint, and a file import and flow export datagrams on
> loopback reached the server. In an earlier round both binaries were run
> under the sandbox settings of the systemd units. What could not be tested
> is listed under [What was tested](#what-was-tested). Nothing here has run
> in a plant.

Read [ot-safety.md](ot-safety.md) before placing a collector in an OT zone,
and [privacy.md](privacy.md) before collecting from zones with workstations.

## Layout

```text
 zone A            zone B (OT cell)        IT or industrial DMZ           IT
[collector] --+   [collector] ------+
              |                     |      +--------------------+
              +---------------------+----> | scanit-server      | <---- [browser]
                 TCP 8443, TLS 1.3 +       |   :8443 collectors |   HTTPS, through a
                 client certificate,       |   :8080 users      |   reverse proxy or
                 outbound only             +---------+----------+   the server's own TLS
                                                     |
                                              [PostgreSQL 18]
                                           same host or internal network
```

| Flow | From | To | Port | Protection |
|---|---|---|---|---|
| Collector API | Each collector | Server | TCP 8443 | TLS 1.3, client certificate (except the one-time `Enroll` call) |
| User API | Browsers | Server | Loopback 8080 behind a proxy, or the server's own TLS listener | Session cookie, CSRF header |
| Database | Server | PostgreSQL | TCP 5432 or Unix socket | Local or internal network; TLS if remote |

There is no flow from the server to a collector, and none from the server
into a monitored zone.

## Files in `deploy/`

| Path | Purpose |
|---|---|
| `deploy/systemd/scanit-server.service` | Hardened unit for the server |
| `deploy/systemd/scanit-collector.service` | Hardened unit for the collector, no capability |
| `deploy/systemd/dropins/scanit-collector-scan.conf` | Optional drop-in: adds `CAP_NET_RAW` for nmap SYN scans |
| `deploy/systemd/scanit-collector.sysusers.conf` | Creates the collector's system user |
| `deploy/server/server.env.example` | Server settings |
| `deploy/collector/collector.env.example` | Collector settings |
| `deploy/collector/policy.example.json` | Local safety policy for an OT collector: passive only |
| `deploy/collector/policy.it-example.json` | Local safety policy that allows scanning one subnet |
| `deploy/collector/snmp-credentials.example.json` | SNMP credentials file with one SNMPv3 and one v2c entry |
| `deploy/collector/snmp-credentials.empty.json` | Credentials file with no entry, for collectors that do not use SNMP |
| `deploy/container/Containerfile.server` | Server image |
| `deploy/container/Containerfile.collector` | Collector image, without engines |
| `deploy/compose.yaml` | Server and PostgreSQL 18 with Podman or Docker |
| `deploy/systemd/zeek-scanit.service`, `zeek-scanit.sysusers.conf`, `zeek-scanit.tmpfiles.conf` | Sample: Zeek as a separate sensor service whose logs the collector follows |
| `deploy/zeek/site.zeek` | Sample Zeek site script for that service: JSON logs, payload-free streams |
| `deploy/secrets/README.md` | How to create the compose secret files |
| `scripts/quickstart.sh` | Trial setup in one command: secrets, compose stack, admin account, demo data |

## Configuration model

Both binaries take flags. Every flag has an environment twin: `--data-dir` is
`SCANIT_DATA_DIR`, `--snmp-credentials` is `SCANIT_SNMP_CREDENTIALS`. The
collector also accepts a JSON config file (`--config`). The unit files and
the compose file use environment variables. The authoritative list is the
help output:

```sh
scanit-server serve -h
scanit-collector run -h
```

Secrets are never flags: the database URL comes from a file
(`--database-url-file`), passwords and tokens from a file, the environment
or standard input. The collector reads its enrolment token only from
`SCANIT_TOKEN` or `--token-file`.

The `admin` commands read the `SCANIT_*` twins of their own flags too
(`SCANIT_SITE`, `SCANIT_ZONE`, `SCANIT_ALLOW`, ...). Keep such variables out
of files that are loaded into an administrator's shell, or an `admin
zone-policy` run will apply them.

## Getting the binaries

There is no release yet. Build from source:

```sh
nix develop -c make build      # bin/scanit-server, bin/scanit-collector
```

The binaries are static (`CGO_ENABLED=0`). Release builds contain no option
to skip TLS verification; that option exists only in builds made with the
`scanit_lab` build tag, which must never be deployed.

### Verifying a release (planned)

The release workflow is configured to publish, for each tag: archives for
linux/amd64, linux/arm64, windows/amd64 and darwin/arm64 (each with
`LICENSE`, `NOTICE` and `THIRD_PARTY_NOTICES`), a file
`scanit_vX.Y.Z_images.txt` naming the container images by digest (see
[Release container images](#release-container-images-planned)), a
`SHA256SUMS` file covering all of these, a Sigstore bundle for it, a
CycloneDX SBOM and a SLSA build provenance attestation. No release has been
produced with it. The intended checks:

```sh
# 1. Integrity of the download.
sha256sum --check --ignore-missing SHA256SUMS

# 2. The checksum file was signed by the project's release workflow.
#    TODO(maintainers): replace OWNER/REPO with the repository's real path.
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/OWNER/REPO/\.github/workflows/release\.yml@refs/tags/v'

# 3. Build provenance.
gh attestation verify scanit_X.Y.Z_linux_amd64.tar.gz --repo OWNER/REPO
```

## Server on a Linux host (systemd)

Requirements: systemd 250 or later, PostgreSQL 18 on the same host or
reachable on an internal network.

1. Database. Create a role and a database owned by it. Give the role a long
   random password.

   ```sh
   sudo -u postgres createuser --pwprompt scanit
   sudo -u postgres createdb --owner=scanit scanit
   ```

2. Binary and settings.

   ```sh
   sudo install -m 0755 bin/scanit-server /usr/local/bin/scanit-server
   sudo install -d -m 0755 /etc/scanit
   sudo install -d -m 0700 /etc/scanit/secrets
   sudo install -m 0644 deploy/server/server.env.example /etc/scanit/server.env
   ```

   Edit `/etc/scanit/server.env`. Set `SCANIT_TLS_HOSTS` to the names and
   addresses collectors will use: they go into the server certificate.

3. Database URL, as a file only root can read. The unit hands it to the
   service as a systemd credential.

   ```sh
   sudo sh -c 'umask 077; cat > /etc/scanit/secrets/database-url'
   # type or paste: postgres://scanit:PASSWORD@127.0.0.1:5432/scanit?sslmode=disable
   # then press Ctrl-D
   ```

   Use `sslmode=verify-full` with a CA when PostgreSQL is on another host.

4. Schema. Either set `SCANIT_MIGRATE=true` in `server.env`, or run the
   migration once by hand:

   ```sh
   sudo scanit-server migrate --database-url-file /etc/scanit/secrets/database-url
   ```

5. Unit.

   ```sh
   sudo install -m 0644 deploy/systemd/scanit-server.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now scanit-server
   ```

6. First administrator. There is no default account. The password is read
   from a file, from `SCANIT_PASSWORD` or from standard input, never from a
   flag. It must be at least 12 characters.

   ```sh
   sudo scanit-server admin create-user --username alice --role admin \
     --database-url-file /etc/scanit/secrets/database-url
   ```

   Roles are `viewer`, `operator` and `admin`. Running the command again for
   an existing user changes the password or role, enables the account if it
   was disabled and ends that user's sessions. Further accounts are easier
   to manage in the web app (Admin > Users, see
   [operations.md](operations.md#users)).

### What the unit does

| Setting | Effect |
|---|---|
| `DynamicUser=yes` | Runs as an unprivileged user that exists only while the service runs |
| `StateDirectory=scanit-server` (0700), `SCANIT_DATA_DIR` | `/var/lib/scanit-server` holds the internal CA key (`ca.key`, 0600) and certificate, and during a CA rotation the previous CA (`ca-previous.*`) and the retired CAs (`ca-retired/`); private to the service |
| `LoadCredential=database-url:...`, `SCANIT_DATABASE_URL_FILE` | The database URL is readable by this service only and never appears in the environment or the process list |
| `CapabilityBoundingSet=` (empty), `NoNewPrivileges=yes`, `PrivateUsers=yes` | No capability, no way to gain one |
| `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes` | The file system is read-only except the state directory; no home directories, no devices |
| `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` | No raw, packet or netlink sockets |
| `SystemCallFilter=@system-service` minus `@privileged @resources` | Reduced system call surface |
| `MemoryDenyWriteExecute=yes`, `LockPersonality=yes`, `RestrictNamespaces=yes` and the `Protect*` set | Reduced kernel surface |

### TLS for the user API

The session cookie (`__Host-scanit_session`) is marked `Secure`, so browsers
must reach the user API over HTTPS. The server enforces this: it refuses to
serve the user API on plain HTTP on anything but a loopback address. The
`__Host-` prefix means the cookie is bound to the exact host name: serve the
web app from the host browsers use, not from a parent domain. Upgrading
from a version that used `scanit_session` signs every user out once.

| Option | Settings |
|---|---|
| Reverse proxy on the same host (default) | `SCANIT_USER_LISTEN=127.0.0.1:8080`; the proxy terminates TLS and forwards to it |
| The server terminates TLS with your certificate | `SCANIT_USER_LISTEN=:8444`, `SCANIT_USER_TLS_CERT`, `SCANIT_USER_TLS_KEY` |
| The server terminates TLS with its internal CA | `SCANIT_USER_TLS_INTERNAL=true`; browsers must trust `ca.crt` (again after a CA rotation, see [operations.md](operations.md#rotating-the-internal-ca)) |

Notes:

- Do **not** proxy the collector API. The server authenticates collectors by
  client certificate and must terminate that TLS itself.
- The proxy must forward the `Host` header unchanged and must not add
  permissive CORS headers.
- Behind a reverse proxy, set `SCANIT_TRUSTED_PROXIES` (`--trusted-proxies`)
  to the proxy's address or CIDR. Only then does the server believe
  `X-Forwarded-For`, taking the right-most address that is not a trusted
  proxy; the proxy must append the client address to that header. Without
  it, every user has the proxy's address: failed logins slow down logins
  through an exponential back-off per account and address (after 3 free
  failures, up to 5 minutes) and per address (after 20, up to 1 minute), so
  a few failures by anyone delay everyone. Nothing is blocked for good.
- A third back-off per account whatever the address (after 10 free
  failures, up to 1 minute) slows guessing spread over many addresses;
  browsers that signed in to the account before (known-device cookie) are
  exempt until 3 failed logins from them (threat model F-25, F-42).
  Rate-limit `/auth/login` in the proxy as well.
- When the server terminates TLS it sends `Strict-Transport-Security`;
  behind a proxy it does not know the browser's scheme, so set HSTS in the
  proxy.
- To serve the web app from the same origin, build it (`make ui`) and set
  `SCANIT_UI_DIR` to the `ui/dist` directory.

### Single sign-on (OpenID Connect)

Off unless `--oidc-issuer` is set. Local accounts keep working beside it.
scanit is a confidential client using the authorization code flow with
PKCE; any provider that implements OpenID Connect discovery fits (Keycloak,
Microsoft Entra ID, Okta, Authentik, Dex, ...). The names and URLs below are
examples: use your own.

The provider always authenticates. Who decides the **role** is set by
`--oidc-role-source`:

- `app` (the default): scanit decides. A person's first sign-in creates
  their account with no role, waiting for an administrator, who approves it
  with a role (or rejects it) on Admin > Users. Roles of single sign-on
  accounts are then changed there like those of local accounts, and the
  provider never overwrites them. `--oidc-allowed-groups` optionally limits
  who may ask for access.
- `claim`: the provider decides. `--oidc-role-map` maps values of a claim
  (groups, roles) to scanit roles at every sign-in; a change at the provider
  applies at the next sign-in. This was the only behaviour before the role
  source existed.

1. At the identity provider, register a confidential web application:
   - redirect (callback) URL: `https://scanit.example.com/auth/oidc/callback`,
     the exact address browsers use to reach scanit;
   - grant type: authorization code (PKCE S256 is always sent);
   - scopes: `openid`, plus `profile` and `email` for a readable name;
   - for `--oidc-allowed-groups` (app) or `--oidc-role-map` (claim), make
     the provider put the claim with the groups or roles in the **ID token**
     (scanit does not call the userinfo endpoint), for example a `groups`
     claim with the user's group names. App mode without an entry gate needs
     no such claim;
   - optionally, a post-logout redirect URL such as `https://scanit.example.com/`.
2. Store the client secret as a file only root can read, and hand it to the
   unit as a credential with a drop-in (`systemctl edit scanit-server`):

   ```sh
   sudo sh -c 'umask 077; cat > /etc/scanit/secrets/oidc-client-secret'
   ```

   ```ini
   [Service]
   LoadCredential=oidc-client-secret:/etc/scanit/secrets/oidc-client-secret
   Environment=SCANIT_OIDC_CLIENT_SECRET_FILE=%d/oidc-client-secret
   ```

3. Set the rest in `/etc/scanit/server.env`. With roles managed in scanit
   (the default):

   ```sh
   SCANIT_OIDC_ISSUER=https://idp.example.com/realms/example
   SCANIT_OIDC_CLIENT_ID=scanit
   SCANIT_OIDC_REDIRECT_URL=https://scanit.example.com/auth/oidc/callback
   SCANIT_OIDC_NAME=Example SSO
   #SCANIT_OIDC_ROLE_SOURCE=app
   # Optional entry gate: only members of these groups may ask for access.
   #SCANIT_OIDC_ROLE_CLAIM=groups
   #SCANIT_OIDC_ALLOWED_GROUPS=scanit-users
   #SCANIT_OIDC_SCOPES=openid,profile,email
   #SCANIT_OIDC_POST_LOGOUT_REDIRECT_URL=https://scanit.example.com/
   #SCANIT_LOCAL_LOGIN_ADMINS_ONLY=true
   ```

   With roles from the provider instead:

   ```sh
   SCANIT_OIDC_ROLE_SOURCE=claim
   SCANIT_OIDC_ROLE_CLAIM=groups
   SCANIT_OIDC_ROLE_MAP=scanit-admins=admin,scanit-operators=operator,scanit-viewers=viewer
   #SCANIT_OIDC_DEFAULT_ROLE=none
   ```

   Restart the service. The log says `single sign-on ready` with the
   `role_source`, or that the provider is not reachable yet (discovery is
   retried at each sign-in). A setting given for the other role source
   (`--oidc-role-map` or `--oidc-default-role` in app mode,
   `--oidc-allowed-groups` in claim mode) stops the server at start with a
   message saying so: a role map left in place would otherwise look as if it
   still granted roles.
4. App mode: sign in once with single sign-on yourself, then approve your
   own account from the local admin (Admin > Users > Waiting for approval),
   or on the server host with `scanit-server admin set-role oidc:<name>
   admin` (see [operations.md](operations.md#approving-single-sign-on-accounts)).

| Setting | Meaning |
|---|---|
| `--oidc-issuer` | The issuer exactly as the provider's discovery document states it (`https` only) |
| `--oidc-client-id`, `--oidc-client-secret-file` | The registered client; the secret is read from a file, never a flag |
| `--oidc-redirect-url` | `https://<scanit host>/auth/oidc/callback`, as registered |
| `--oidc-role-source` | `app` (default): roles are given on Admin > Users and a first sign-in waits for approval. `claim`: roles come from `--oidc-role-map` at every sign-in |
| `--oidc-role-claim` | The ID token claim holding group or role names (default `groups`); a dotted name reaches into objects, such as `realm_access.roles`. Read by `--oidc-allowed-groups` (app) or `--oidc-role-map` (claim) |
| `--oidc-allowed-groups` | App only. `<claim value>,...`: who may ask for access. Anyone else is refused at sign-in ("not given access") and no account is created. Empty (default): anyone the provider authenticates may ask |
| `--oidc-max-pending` | App only. Most accounts waiting for approval at once (default 500, 1 to 100000); rejected requests do not count |
| `--oidc-role-map` | Claim only. `<claim value>=<role>,...`; the highest role matched wins |
| `--oidc-default-role` | Claim only. Role when nothing matches: `none` (default, sign-in refused), `viewer` or `operator`. `admin` is refused: admins are always granted by an explicit rule |
| `--oidc-name` | Name on the sign-in button ("Sign in with Example SSO") |
| `--oidc-post-logout-redirect-url` | Sent with RP-initiated logout when the provider advertises an `end_session_endpoint` |
| `--local-login-admins-only` | Password sign-in only for local admins: everyone else uses single sign-on, a local admin stays the break-glass account for when the provider is down |

Notes:

- App mode: a person waiting for approval has no session at all, so they
  reach nothing. Their browser shows a page saying their account waits for
  an administrator, with their name and the provider, and a sign-out. With
  a provider that lets anyone register (a public social login), set
  `--oidc-allowed-groups` or restrict the application at the provider: at
  most `--oidc-max-pending` requests wait at once, then new ones are
  refused until some are approved, rejected or deleted.
- Claim mode: when the provider stops granting a role, the next sign-in
  attempt is refused, ends the account's sessions and clears its role.
- App mode: the entry gate is checked at every sign-in. A person who leaves
  the allowed groups is refused at their next sign-in, and their open
  sessions and remembered browsers end then (their account and role stay
  for when they come back). Until they sign in again, an open session lasts
  until it expires: disable the account to end it at once.
- Claim mode: the role is evaluated again at every sign-in; a change at the
  provider takes effect at the user's next sign-in and ends their other
  sessions. A person removed at the provider keeps an open scanit session
  until it expires (`--session-ttl`, default 12 hours) or an admin disables
  the account or signs it out (Admin > Users).
- Switching an existing deployment between role sources is described in
  [operations.md](operations.md#switching-the-role-source).
- Accounts are created at their first sign-in (`oidc:<preferred_username>`,
  else the e-mail, else the `sub`). They are matched by issuer and `sub`
  only: a renamed account at the provider stays the same scanit account.
- A provider whose certificate comes from an internal CA: add that CA to
  the system store, or point `SSL_CERT_FILE` at a bundle that includes it
  (for example in a drop-in).
- The server's clock must be right: ID tokens are short-lived.
- Keep at least one local admin (`admin create-user --role admin`) for when
  the provider is unavailable or misconfigured. In app mode it is also how
  the first single sign-on admin gets approved.

### Zones, scan policy and enrolment tokens

Sites, zones and tokens can be managed in the web app by an admin, or from
the server host:

```sh
# One-time token for a collector in zone "office" of site "Plant".
# --create makes the site and the zone if they do not exist. The token goes
# to standard output; the CA fingerprint collectors pin goes to standard
# error, read from --data-dir (give the server's data directory).
sudo scanit-server admin create-token --site Plant --zone office --create \
  --modes scan,netgear,import --data-dir /var/lib/scanit-server \
  --database-url-file /etc/scanit/secrets/database-url > token

# Opt a subnet of that zone in to active scanning, with a rate cap.
sudo scanit-server admin zone-policy --site Plant --zone office \
  --allow 192.0.2.0/24 --max-pps 100 \
  --database-url-file /etc/scanit/secrets/database-url
```

`zone-policy` is incremental: only the settings given on the command line
(or through their `SCANIT_*` twins) change, and it prints the resulting
policy. Give an empty value to clear a list (`--allow ''`). Every change is
written to the audit log. Its switches:

| Flag | Meaning |
|---|---|
| `--allow`, `--deny` | CIDRs opted in to active scanning, and never to be scanned. Both must lie inside the zone's CIDRs. |
| `--max-pps` | Packet rate cap for active jobs (0: collector default of 100). The collector never exceeds 10,000 or its local value. |
| `--max-nmap-timing` | Highest nmap timing template, 0 to 5 (0: default 3). |
| `--allow-service-detection`, `--allow-os-detection` | Allow nmap `-sV` and `-O` in this zone. The collector's local policy must allow them too. |
| `--collect-usernames`, `--collect-process-args`, `--collect-snmp-contact` | Privacy switches, off by default. See [privacy.md](privacy.md). |
| `--collect-domains`, `--collect-access-accounts` | Keep DNS/TLS names and remote-access account names from this zone, off by default; the collector must be told too (`--sensor-collect-domains`, `--collect-access-accounts`). Switching `--collect-access-accounts=false` also clears the accounts already stored for the zone. |

A zone has no scan policy by default, so no active job is accepted for it.
A zone marked passive-only accepts none whatever the policy says. An OT zone
also accepts active jobs only while one of its maintenance windows is open
(`admin maintenance-window`, [ot-safety.md](ot-safety.md#maintenance-windows)).

`create-token --modes` fixes what the collector may enrol as (`netgear`,
`flow`, `scan`, `sensor`, `agent`, `import`); it is required. The
collector's `enroll --modes` is required too and must be the token's modes
or a subset: a refusal names the modes the token allows and the `--modes`
to give. The token is valid once, for `--ttl` (default 1 hour, at most 24).

Other administration commands:

| Command | Purpose |
|---|---|
| `scanit-server admin undo-merge --decision <id> --reason <text>` | Reverse a recorded device merge (`merge_decisions.id`); operators can also do it with the `UndoMerge` RPC. It does not reverse an address move. What comes back and what stays on the survivor: docs/operations.md, "Merge candidates". |
| `scanit-server admin zone-summary --site <name> --hours 24` | Prototype of the aggregated zone-to-zone flow summary, with its timing; `--explain` prints the query plan. |
| `scanit-server admin maintenance-window list\|add\|delete\|require` | Maintenance windows for active jobs and the per-zone requirement; see [operations.md](operations.md#maintenance-windows). |
| `scanit-server admin ca status\|rotate\|finish` | Rotation of the internal CA, planned (`rotate`, then `finish` once every collector has moved) or emergency (`rotate --revoke-old`); see [operations.md](operations.md#rotating-the-internal-ca). |

Commands that use the internal CA need the server's data directory, given
as `--data-dir` or `SCANIT_DATA_DIR`: `admin create-token` (to print the
fingerprint), `admin ca` and `seed-demo --live-collector-state`. They stop
with "no CA in the data directory" when it is not there and never create
one; only `admin ca rotate` and `admin ca finish` write to the directory
(under a lock, files given the directory's owner when run as root, so the
service can read them), and a running server picks the change up within
10 seconds. `seed-demo --live-collector-state <dir>` writes a usable
collector key into `<dir>`: give it a new, empty directory (it changes the
directory's mode to 0700, and a key file that already exists keeps its
mode; see threat model F-36).

### Review queue and retention

Sightings that a zone-bound collector sent about another zone wait in a
review queue (web app, or the `ListQuarantinedSightings` and
`ResolveQuarantinedSighting` RPCs, operator role). Applying one replays it
with site-wide authority under the collector's identity, after the same
checks as on ingest; it is refused when the collector was revoked or when
the collector sent different content since the entry was listed. The queue
keeps at most 500 open entries per collector and ages out after 30 days:
retention class `quarantined_sightings`, changed like the others with SQL in
the `retention` table.

### Server limits and health

| Setting | Default | Effect |
|---|---|---|
| `--push-rate-per-minute` (`SCANIT_PUSH_RATE_PER_MINUTE`) | 120 | `PushObservations` calls per collector and minute; each holds at most 5,000 observations |
| `--max-new-devices-per-hour` (`SCANIT_MAX_NEW_DEVICES_PER_HOUR`) | 20,000 | New devices one collector may create per hour; `-1` disables the limit. The first refusal of each hour is audited. |
| `--trusted-proxies` (`SCANIT_TRUSTED_PROXIES`) | none | See [TLS for the user API](#tls-for-the-user-api) |

`GET /healthz` on the user API answers `{"status":"ok"}` when the server can
reach its database and `503` otherwise; it needs no session and says nothing
else. `scanit-server healthcheck` uses it: it connects to the collector
listener, asks `/healthz` on the user listener and exits 0 or 1. It reads the
same listen settings as `serve` (`SCANIT_COLLECTOR_LISTEN`,
`SCANIT_USER_LISTEN`) and speaks HTTPS when `SCANIT_USER_TLS_INTERNAL=true`
or `SCANIT_USER_TLS_CERT` is set, or with `--user-tls`.

On SIGTERM or SIGINT both listeners stop accepting connections at once and
requests in flight get up to 20 s to finish; whatever still runs then is
cancelled (an unfinished push rolls back and the collector sends it again),
and the database pool is closed. Give the service manager at least 30 s
before it kills the process: the systemd unit sets `TimeoutStopSec=30s` and
the compose file `stop_grace_period: 30s`.

### Database hardening

- [ ] PostgreSQL listens on loopback or a Unix socket when it shares the
      host; otherwise on an internal interface only, with TLS.
- [ ] `pg_hba.conf` allows the `scanit` role from the server only, with
      `scram-sha-256`.
- [ ] The run-time role owns no other database and is not a superuser.
- [ ] Disk or volume encryption is on. The inventory is a map of your
      network.
- [ ] Backups are encrypted and access controlled. Test a restore.
- [ ] Nobody uses `scripts/dev-pg.sh` for real data. It has no password.

### What to back up

| Item | Where | If lost |
|---|---|---|
| Database | PostgreSQL | The inventory, history, users and audit log are gone |
| Server data directory | `/var/lib/scanit-server` | The internal CA is gone; every collector must enrol again |
| Local policy and credentials | `/etc/scanit/collector/` on each collector | Recreate by hand |

The collector's key is not backed up. Enrol the collector again instead.

## Server with containers

`deploy/compose.yaml` runs the server and PostgreSQL 18. It works with
`podman compose` and `docker compose`. The server image contains the built
web app and serves it on the user API.

For a trial, `scripts/quickstart.sh up` does every step below (secrets,
start, first administrator with a generated password kept in
`deploy/secrets/admin_password`); see the [README](../README.md#try-it-in-containers).
By hand:

```sh
cat deploy/secrets/README.md             # create the two secret files
podman compose -f deploy/compose.yaml up -d --build

# First administrator. The password comes from your shell's environment and
# does not appear on a command line.
read -r -s SCANIT_PASSWORD && export SCANIT_PASSWORD
podman compose -f deploy/compose.yaml exec -e SCANIT_PASSWORD server \
  /usr/local/bin/scanit-server admin create-user --username alice --role admin
unset SCANIT_PASSWORD
```

| Property | Server | Database |
|---|---|---|
| Image | Built from `Containerfile.server`: static binary and the built web app on distroless, no shell, about 22 MB | Official `postgres:18`, pinned by digest |
| User | 65532 | 999 (`postgres`) |
| Root file system | Read-only | Read-only, with tmpfs for `/tmp` and the socket directory |
| Capabilities | All dropped, `no-new-privileges` | All dropped, `no-new-privileges` |
| Network | `front` and `db` | `db` only, which is internal: no route out, no published port |
| Secrets | `database_url` file | `db_password` file |
| Healthcheck | `scanit-server healthcheck` (both listeners and the database) | `pg_isready` |
| State | Volume `server-state` (CA) | Volume `db-data` |

Notes:

- Migrations run at start (`SCANIT_MIGRATE=true`).
- Inside a container the user API cannot listen on loopback, so the compose
  file makes the server terminate TLS for users with its internal CA
  (`SCANIT_USER_TLS_INTERNAL=true`) on `https://localhost:8080`. Trust the
  CA in your proxy or browser, or mount your own certificate and set
  `SCANIT_USER_TLS_CERT` and `SCANIT_USER_TLS_KEY`.
- Set `SCANIT_TLS_HOSTS` in the environment of `podman compose` to the names
  and addresses collectors and browsers use. The default covers `localhost`
  only.
- Host ports are `SCANIT_COLLECTOR_PORT` (default 8443, on
  `SCANIT_COLLECTOR_ADDR`, default all interfaces) and `SCANIT_USER_PORT`
  (default 8080, loopback). Set `SCANIT_COLLECTOR_ADDR` to the address
  collectors use and restrict the port with the host firewall to the
  collectors' addresses.
- The connection between the two containers is not encrypted. It stays on
  the internal network of one host. Use TLS if you split them.
- With port forwarding, the server sees every client at the container
  gateway address. The login back-off described under
  [TLS for the user API](#tls-for-the-user-api) is then shared by all users;
  put a reverse proxy in front and set `SCANIT_TRUSTED_PROXIES`.
- The server image declares the same healthcheck (`HEALTHCHECK`); Docker
  uses it, Podman keeps it only for images built with `--format docker`,
  which is why the compose file repeats it.

### Release container images (planned)

For each version tag the release workflow builds both images from the
tagged source for linux/amd64 and linux/arm64 and pushes them to GitHub's
registry:

- `ghcr.io/OWNER/scanit-server:X.Y.Z`
- `ghcr.io/OWNER/scanit-collector:X.Y.Z`

Each image index is signed keylessly with cosign by the release workflow,
carries a SLSA build provenance attestation (in the registry and on GitHub)
and a BuildKit SBOM and provenance. The images contain `LICENSE`, `NOTICE`
and `THIRD_PARTY_NOTICES` under `/usr/share/doc/scanit/`. There is no
`latest` tag. No image has been published yet.

A tag can be moved; a digest cannot. Deploy by digest:

1. Take the reference from the release asset `scanit_vX.Y.Z_images.txt`,
   after checking `SHA256SUMS` and its signature as above. Each line reads
   `ghcr.io/OWNER/scanit-server:X.Y.Z@sha256:...`.
2. Verify the signature and the provenance of that digest:

   ```sh
   # TODO(maintainers): replace OWNER/REPO with the repository's real path.
   image=ghcr.io/OWNER/scanit-server@sha256:...
   cosign verify "$image" \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     --certificate-identity-regexp '^https://github\.com/OWNER/REPO/\.github/workflows/release\.yml@refs/tags/v'
   gh attestation verify "oci://$image" --repo OWNER/REPO
   # The SBOM attached by BuildKit:
   docker buildx imagetools inspect "$image" --format '{{ json .SBOM }}'
   ```

3. Pin the digest where the image is named. For compose, replace the
   `build:` section and the `image:` line of the `server` service with:

   ```yaml
   image: ghcr.io/OWNER/scanit-server:X.Y.Z@sha256:...
   ```

   With both a tag and a digest, the runtime pulls by digest; the tag is a
   reminder for people. For the collector, use the same reference in
   `podman run` (see [Collector in a container](#collector-in-a-container)).
4. To upgrade, repeat with the new release's file and read
   [Upgrading](#upgrading) first.

## Collector on a Linux host (systemd)

One collector per zone that needs visibility. Decide what it will do first:

| Work | Needs | Unit |
|---|---|---|
| File imports | Nothing | Base unit, or no service at all: `scanit-collector import` |
| SNMP queries to network equipment | UDP to the switches, a credentials file | Base unit |
| nmap connect scans | `nmap` installed | Base unit |
| nmap SYN scans, OS detection | `nmap` installed, `CAP_NET_RAW` | Base unit plus the scan drop-in |
| Flow receiver | A UDP port reachable by the exporters only; `--flow-listen`, `--flow-exporters` | Base unit; flags in `collector.env`. See [collection.md](collection.md#flow-export) |
| Host inventory of the collector host | Agent mode in the token | Base unit |
| Passive sensor (Zeek) | Zeek with `CAP_NET_RAW` and `CAP_NET_ADMIN` in its own service; the collector follows its logs | Base unit, `--sensor-logs`. See [Passive sensor](#passive-sensor) |

1. User, binary, directories.

   ```sh
   sudo install -m 0644 deploy/systemd/scanit-collector.sysusers.conf /etc/sysusers.d/scanit-collector.conf
   sudo systemd-sysusers
   sudo install -m 0755 bin/scanit-collector /usr/local/bin/scanit-collector
   sudo install -d -m 0755 /etc/scanit /etc/scanit/collector
   sudo install -d -m 0700 -o scanit-collector -g scanit-collector /var/lib/scanit-collector
   sudo install -m 0644 deploy/collector/collector.env.example /etc/scanit/collector/collector.env
   ```

2. Local policy. Start from the passive-only sample. See
   [Collector local policy](#collector-local-policy).

   ```sh
   sudo install -m 0644 -o root -g root deploy/collector/policy.example.json /etc/scanit/collector/policy.json
   ```

3. SNMP credentials. The file must exist. Use the empty one when the
   collector does not query network equipment. See
   [Collector credentials](#collector-credentials).

   ```sh
   sudo install -m 0600 -o root -g root deploy/collector/snmp-credentials.empty.json \
     /etc/scanit/collector/snmp-credentials.json
   ```

4. Enrolment. On the server, create a one-time token for the site and zone
   (see [Zones, scan policy and enrolment tokens](#zones-scan-policy-and-enrolment-tokens)).
   `admin create-token` prints the CA fingerprint; the server also logs it
   at start (`ca_fingerprint_sha256`), the web app shows it with the token,
   and it can be read from the certificate:

   ```sh
   # on the server host
   sudo openssl x509 -in /var/lib/scanit-server/ca.crt -noout -fingerprint -sha256
   ```

   During a CA rotation the fingerprint to pin is the previous CA's
   (`ca-previous.crt`), which still signs the server certificate:
   `admin create-token` and `admin ca status` print the right one.

   On the collector host, run the enrolment as the service user so that the
   key lands in the state directory with the right owner. Give the token in
   a file or in `SCANIT_TOKEN`, not on the command line: arguments are
   visible to other users of the host.

   ```sh
   sudo -u scanit-collector sh -c 'umask 077; cat > /var/lib/scanit-collector/token'   # paste, Ctrl-D
   sudo -u scanit-collector scanit-collector enroll \
     --state-dir /var/lib/scanit-collector \
     --server https://scanit.example.internal:8443 \
     --ca-fingerprint 'AB:CD:...' \
     --token-file /var/lib/scanit-collector/token \
     --modes scan,netgear,import
   sudo rm /var/lib/scanit-collector/token
   ```

   The collector refuses to enrol unless it can authenticate the server:
   give `--ca-fingerprint`, or `--ca <file>` with the CA certificate. Carry
   the fingerprint and the token by a channel you trust. The token works
   once and expires after an hour by default (24 hours at most).

   The collector generates its key locally. The certificate is valid for 30
   days by default and is renewed automatically while the collector runs.

5. Unit.

   ```sh
   sudo install -m 0644 deploy/systemd/scanit-collector.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now scanit-collector
   ```

   The unit refuses to start when `/etc/scanit/collector/policy.json` is
   missing. The collector itself rejects every active job when it has no
   local policy.

### The scan drop-in

The base unit has an empty capability set. nmap then runs unprivileged
connect scans only. SYN scans and OS detection need raw sockets.

```sh
sudo install -d /etc/systemd/system/scanit-collector.service.d
sudo install -m 0644 deploy/systemd/dropins/scanit-collector-scan.conf \
  /etc/systemd/system/scanit-collector.service.d/50-scan.conf
sudo systemctl daemon-reload && sudo systemctl restart scanit-collector
```

It changes four things and nothing else:

| Setting | Why |
|---|---|
| `AmbientCapabilities=CAP_NET_RAW`, `CapabilityBoundingSet=CAP_NET_RAW` | The single capability nmap needs; inherited by the nmap child process |
| `PrivateUsers=no` | A capability inside a private user namespace does not open raw sockets on the host network |
| `RestrictAddressFamilies=AF_PACKET` (added) | nmap sends Ethernet frames on local segments |
| `SCANIT_NMAP_PRIVILEGED=true` | The collector passes `--privileged` to nmap, which otherwise assumes it has no raw socket access because it is not root |

Do not install the drop-in on a collector in a passive-only zone.

Not verified: nmap SYN scans with `CAP_NET_RAW` as the only capability
under this unit. That test needs root. nmap's own documentation mentions
further capabilities for some features.

### nmap

The collector looks for `nmap` once, at start-up, and keeps the absolute
path. Set `SCANIT_NMAP_PATH` to fix it explicitly. Without nmap the
collector still starts and nmap jobs fail with a clear error.

What the collector puts on the nmap command line: XML output, the timing
template (capped by the policy), `--max-rate`, `--max-parallelism`,
`--max-hostgroup` and `--scan-delay` (from the policy rate), the validated
port list, `-sV` and `-O` when the job asks for them and both the zone and
the local policy allow them, `-n` with `--nmap-no-dns`, and the validated
targets as literal addresses and CIDRs. It never passes a script option and
never uses a shell. nmap runs with a fixed minimal environment (`PATH=`,
`LC_ALL=C`, `LANG=C`) in the root directory.

### Passive sensor

What the sensor sees and its three ways to run are in
[collection.md](collection.md#passive-sensor-zeek). Deployment rules:

- **Privileges stay on Zeek.** Capturing needs `CAP_NET_RAW` and
  `CAP_NET_ADMIN` on the Zeek process. The collector never escalates and
  must not get these capabilities.
- **Under systemd, run Zeek in its own service** and give the collector
  `--sensor-logs <Zeek's current log directory>` (`SCANIT_SENSOR_LOGS` in
  `collector.env`). The shipped collector unit sets `NoNewPrivileges=yes`
  and an empty `CapabilityBoundingSet=`; the collector then refuses
  `--sensor-interface` (it checks for `no_new_privs` and for the
  capabilities) and says to use this layout. Loosening the unit would hand
  the capabilities to the collector as well; do not. Sample files:
  `deploy/systemd/zeek-scanit.service` (Zeek with `CAP_NET_RAW` and
  `CAP_NET_ADMIN` as ambient capabilities, logs group-readable by
  `scanit-collector`), `zeek-scanit.sysusers.conf`,
  `zeek-scanit.tmpfiles.conf` (prunes rotated logs) and
  `deploy/zeek/site.zeek` (JSON logs, payload-free streams only). The unit
  passes `systemd-analyze verify` apart from the missing Zeek binary on the
  test machine and scores 3.4 in `systemd-analyze security`; it has not
  been run with a live capture by the project.
- Zeek must write JSON logs (`redef LogAscii::use_json = T;`). The collector
  only reads that directory. Give the collector's user read access to it
  and nothing more.
- The capture interface has no IP address. With `--sensor-interface` the
  collector checks it and refuses an addressed interface unless
  `--sensor-allow-addressed-interface` is given (lab only).
- `--sensor-zeek-load` and `--sensor-zeek-plugin-dir` (ICSNPP packages)
  become code inside Zeek, which holds capture privileges. Install them
  owned by root, not writable by anyone else, and give the real directory,
  not a path through a symbolic link.
- Domains need both switches: `--sensor-collect-domains` on the collector
  and `collect_domains` on the zone (`admin zone-policy
  --collect-domains`); the server removes domains from every source when
  the zone's switch is off. See [privacy.md](privacy.md).
- Positions in the logs are kept in `<state-dir>/sensor-logs-offsets.json`
  (or `sensor-offsets.json` for the supervised way). In the supervised way
  the collector deletes rotated logs from its own working directory
  (`<state-dir>/sensor/zeek`) once read; in the follow way it deletes
  nothing.

The collector container image contains no Zeek. `import --zeek-logs` works
in it without Zeek.

### File permissions

| Path | Owner | Mode | The service can |
|---|---|---|---|
| `/usr/local/bin/scanit-collector` | root | 0755 | Execute |
| `/etc/scanit/collector/policy.json` | root:root | 0644 | Read. `/etc` is read-only for the service. |
| `/etc/scanit/collector/snmp-credentials.json` | root:root | 0600 | Not read it directly. systemd gives the service a private copy (0400). |
| `/var/lib/scanit-collector/` | scanit-collector | 0700 | Read and write: key, certificate, spool, job journal |

The collector refuses to start when its state directory or key is
accessible by group or others, and refuses a credentials file that is.

## Collector local policy

The format is owned by the collector team (`internal/collector/policy`).
The sample files are loaded by the collector's own parser as part of the
checks on this repository. The file is JSON. Unknown fields and malformed
CIDRs are errors, so a typing mistake cannot silently loosen the policy.

| Field | Type | Meaning |
|---|---|---|
| `passive_only` | boolean | When true, the collector runs no job that sends packets to devices, whatever the server says. |
| `allowed_cidrs` | list of CIDRs | Active jobs may only target addresses inside this list **and** inside the server's list. An empty list allows nothing. |
| `denied_cidrs` | list of CIDRs | Never targeted. Added to the server's deny list. Deny wins over allow. |
| `max_packets_per_second` | integer | Upper bound on the engine's packet rate (and on SNMP requests per second). The lower of this and the server's value applies. Without it the collector uses at most 100. Values above 10,000 are refused. |
| `max_nmap_timing` | integer 0 to 5 | Cap on the nmap timing template. Default 3. |
| `max_target_addresses` | integer | Cap on the number of addresses one job may cover. Default 65536; values above 16,777,216 are refused. An SNMP job covers at most 1,024. |
| `allow_service_detection` | boolean | Allows nmap `-sV`, if the zone allows it too. Default false. |
| `allow_os_detection` | boolean | Allows nmap `-O`, if the zone allows it too. Default false. |
| `allow_process_args` | boolean | Privacy switch. Collection happens only if this **and** the server policy enable it. |
| `allow_usernames` | boolean | Privacy switch, same rule. |
| `active_windows` | list of windows | Optional. When present, an active job may only start, and is stopped, inside one of these windows **and** inside a window the server requires for the zone. Present but empty: no active job. Absent: no local window restriction. See below. |

Rules:

- The server cannot change this file and the collector cannot write it.
- Without a local policy file the collector rejects every active job.
- The effective policy is never looser than either side. A setting the
  file leaves out counts as the collector default (100 packets per second,
  timing 3, no service or OS detection), so a server cannot raise them
  without the file. Hard maxima apply whatever both sides say: 10,000
  packets per second, timing 5, 16,777,216 addresses per job.
- Targets must be literal IPv4 or IPv6 addresses or CIDRs. Host names,
  ranges, IPv6 zones and IPv4-mapped IPv6 addresses are refused.
- CIDRs in the file must have no host bits set (`192.0.2.0/24`, not
  `192.0.2.5/24`).
- For an OT cell: `"passive_only": true` and an empty allow list
  (`policy.example.json`).
- To defer to the server for scope, list `0.0.0.0/0` and `::/0` explicitly.
  Do this in IT zones only, and prefer listing the real subnets.
- The file is read once at start-up. Restart the collector after a change.
  Changes follow the site's change process.
- Targets in reserved and translated ranges are refused whatever the
  policies allow: loopback, link-local, multicast, broadcast, `0.0.0.0/8`,
  IPv4-compatible IPv6, NAT64, 6to4 and Teredo.

A window in `active_windows` is weekly or one-off. Weekly: `days` (`mon`
to `sun`), `start_time` (`HH:MM`, 24-hour, local time of `time_zone`),
`duration_minutes` (1 to 10,080) and `time_zone` (an explicit IANA name;
`Local` is refused). One-off: `starts_at` and `ends_at` in RFC 3339, at most
31 days apart. `label` is free text for people. A two-minute margin applies
at both ends ([ot-safety.md](ot-safety.md#maintenance-windows)).

```json
"active_windows": [
  {"label": "weekly OT maintenance", "days": ["tue", "thu"], "start_time": "02:00",
   "duration_minutes": 120, "time_zone": "Europe/Paris"},
  {"label": "annual shutdown", "starts_at": "2026-12-24T06:00:00+01:00",
   "ends_at": "2026-12-24T18:00:00+01:00"}
]
```

## Collector credentials

The format is owned by the collector team (`internal/collector/snmp`).

Secrets used to query devices stay on the collector. A job names a
credential (`credential_ref`); it never contains the secret.

- One JSON file holds every credential, keyed by name
  (`--snmp-credentials`, `SCANIT_SNMP_CREDENTIALS`).
- The name is the `credential_ref` of a job. It must match
  `[a-z0-9_-]{1,64}`.
- The collector refuses the file when it is readable by group or others.
  With the systemd unit, keep it `root:root` mode 0600; the unit passes it
  to the service as a systemd credential.
- The file is read again for each job, so an edit applies without a restart
  when the collector reads it directly. With the systemd unit the private
  copy is made at service start: restart the service after an edit.
- Unknown fields are errors.

```json
{
  "credentials": {
    "core-switches": {
      "version": "3",
      "username": "scanit-ro",
      "auth_protocol": "SHA256",
      "auth_password": "REPLACE-ME-AUTH",
      "priv_protocol": "AES",
      "priv_password": "REPLACE-ME-PRIV"
    },
    "legacy-switches": {
      "version": "2c",
      "community": "REPLACE-ME"
    }
  }
}
```

| Field | Meaning |
|---|---|
| `version` | `"3"` or `"2c"` |
| `community` | SNMPv2c community |
| `port` | UDP port, default 161 |
| `username`, `auth_password`, `priv_password` | SNMPv3. Only authentication with privacy is supported. Passwords have at least 8 characters. |
| `auth_protocol` | `SHA` (default), `SHA224`, `SHA256`, `SHA384`, `SHA512`, `MD5` |
| `priv_protocol` | `AES` (default), `AES192`, `AES256`, `AES192C`, `AES256C`, `DES` |
| `context_name` | SNMPv3 context, optional |

Guidance:

- Create a read-only account or community for scanit alone. Never reuse a
  read-write community. The collector only sends read requests.
- SNMPv2c sends the community in clear text on the network. Anyone who can
  capture traffic in the zone can read it. Prefer SNMPv3.
- Restrict SNMP on each device to the collector's address.
- `sysContact` usually names a person. It is not collected unless
  `--snmp-collect-contact` is set.

## Collector without a service: imports and bundles

```sh
# Push recorded files through an enrolled collector.
scanit-collector import --nmap-xml scan.xml
scanit-collector import --devices-csv devices.csv --links-csv links.csv
scanit-collector import --snmpwalk switch1.walk --snmp-target 192.0.2.1
scanit-collector import --flows-csv flows.csv

# Deliver what an earlier import saved while the server was unreachable.
scanit-collector import --replay

# A site with no route to the server: collect into a bundle file, carry it
# by the plant's approved method, push it from a connected collector.
scanit-collector bundle --out site.bundle --nmap-xml scan.xml
scanit-collector bundle --out site.bundle --policy policy.json \
  --nmap-targets 192.0.2.0/28 --nmap-ports 22,80,443,502
scanit-collector import --bundle site.bundle
```

Imports are idempotent: batch identifiers are derived from the file content,
the collector, the zone and the options, so pushing the same file or bundle
again changes nothing on the server. Batches that could not be delivered are
kept in `<state-dir>/import-spool` until the next import or `--replay`.

Active collection into a bundle goes through the same local policy check;
without `--policy` it is refused. A bundle carries a checksum that detects
corruption. It is not signed and not encrypted: it is only as trustworthy
as the way it was carried, and it contains inventory data.

## Collector in a container

`deploy/container/Containerfile.collector` builds an image (about 14 MB)
for SNMP collection and file imports. It contains **no engine**: nmap is not
included, for size, for attack surface, and because redistributing nmap has
licence conditions (see [licensing.md](licensing.md)). Use the systemd
installation for scan mode.

```sh
podman build -f deploy/container/Containerfile.collector -t scanit-collector:dev .

# Enrol once. The key is written to the named volume.
read -r -s SCANIT_TOKEN && export SCANIT_TOKEN
podman run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  -e SCANIT_TOKEN -v scanit-collector-state:/var/lib/scanit \
  scanit-collector:dev enroll --server https://scanit.example.internal:8443 \
  --ca-fingerprint 'AB:CD:...' --modes netgear,import
unset SCANIT_TOKEN

# Run.
podman run -d --name scanit-collector \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v scanit-collector-state:/var/lib/scanit \
  -v /etc/scanit/collector/policy.json:/etc/scanit/collector/policy.json:ro \
  scanit-collector:dev
```

Use a named volume for the state, as shown. The collector insists on a
state directory with mode 0700 owned by its own user (65532 in the image),
which a bind-mounted host directory often does not satisfy under rootless
Podman. For SNMP, mount a credentials file that is owned by UID 65532 with
mode 0600 and set `SCANIT_SNMP_CREDENTIALS` to its path.

The image can also run the flow receiver; ports above 1023 need no
capability. Publish the UDP port on the management address only, for
example `-p 192.0.2.10:2055:2055/udp`, and pass `--flow-listen 0.0.0.0:2055`
(inside the container) with `--flow-exporters`. Container port forwarding
can replace the exporter's source address with a gateway address, which
defeats the allow-list; with rootless Podman check the source addresses the
collector logs, or use `--network host` and listen on the management
address directly.

## Collector on Windows and macOS (untested)

The Windows and macOS builds compile; neither has been run by the project.

### Windows

The collector answers the Service Control Manager itself when it is started
as a service (`cmd/scanit-collector/service_windows.go`): it runs the command
line registered with the service and stops cleanly on Stop and Shutdown. It
does not install itself. Intended registration, from an elevated prompt:

```bat
sc.exe create scanit-collector start= auto obj= "NT SERVICE\scanit-collector" ^
  binPath= "\"C:\Program Files\scanit\scanit-collector.exe\" run --agent --config \"C:\ProgramData\scanit\collector.json\""
```

| Topic | Rule |
|---|---|
| Path quoting | Quote the executable path inside `binPath` as shown; an unquoted path with spaces is a classic privilege-escalation path. |
| Account | A virtual service account (`NT SERVICE\scanit-collector`), not `LocalSystem`, unless the host agent must attribute every process's sockets (that needs `PROCESS_QUERY_LIMITED_INFORMATION` on other processes). |
| Files | Program under `%ProgramFiles%\scanit` (Administrators write only); config, policy, credentials and state under `%ProgramData%\scanit`. Policy: Administrators write, service account read. Credentials and state: Administrators and the service account only. Remove inherited access for `Users`. The collector's own permission checks on key and credential files are skipped on Windows, so the access lists are the only protection. |
| Logs | Under the service manager the collector's output is discarded. Diagnose by running the same command line interactively. |
| Scan mode | Needs nmap and the Npcap driver, installed separately by the operator (Npcap has its own licence and redistribution limits). Raw scans need administrative rights; expect scan mode to be Linux-first. |
| Where not to install | Not on an HMI, an engineering station or a historian without the vendor's written consent. See [ot-safety.md](ot-safety.md). |

### macOS

No launchd sample is provided. The host agent reads sockets with
`/usr/sbin/lsof`; without root it sees only the collector user's own
processes.

## Upgrading

1. Back up the database and the CA (see
   [operations.md](operations.md#backup-and-restore)).
2. Replace the binaries or images and restart `serve` with `--migrate` (the
   compose file sets `SCANIT_MIGRATE=true`), or run `scanit-server migrate`
   first.
3. Upgrades from versions before the fourth review: after upgrading, device
   placements made by earlier versions are marked unreviewed and are not
   treated as authoritative until a collector of the zone sees the device
   again or an operator confirms it. Enrichment facts carried over from
   earlier versions rank below every live source and are replaced as soon as
   any collector reports the same fact.
4. Collectors: replace the binary and restart. A token without modes
   (created before they were required) allows `netgear` and `scan` only,
   and every enrolment must state its modes.

Migrations 0005 to 0009 were applied by the security team to a database
populated by the round-two version (two demo sites): device, conversation,
attribute, identifier and observation counts and the one-minute traffic
totals were unchanged; external endpoints were split per site; every
device became unreviewed. Down migrations were not tested.

## Hardening summary

Scores from `systemd-analyze security --offline=yes` (systemd 262; lower is
better, 0 to 10):

| Unit | Exposure |
|---|---|
| `scanit-server.service` | 1.1 OK |
| `scanit-collector.service` | 1.1 OK |
| `scanit-collector.service` with the scan drop-in | 1.6 OK |

The remaining points come from network access, which both services need.

Checklist for a deployment:

- [ ] Server and database are not reachable from OT zones except on the
      collector API port.
- [ ] The host firewall limits the collector API to known collector
      addresses.
- [ ] The user API is behind TLS. Behind a proxy, `SCANIT_TRUSTED_PROXIES`
      names it, and `/auth/login` is also rate-limited there.
- [ ] No secret is in an environment file, a unit file or a command line.
- [ ] Each collector has a local policy file reviewed by the zone's owner.
- [ ] The scan drop-in is installed only where scanning is approved.
- [ ] A flow receiver listens on a management address only, and the host
      firewall limits its port to the exporters.
- [ ] `systemctl show -p CapabilityBoundingSet scanit-collector` shows what
      you expect.
- [ ] Time is synchronised on servers and collectors; certificates and
      timestamps depend on it.
- [ ] Logs go to the journal and are forwarded to your log system.
- [ ] Revoking a collector in the UI is part of the decommissioning
      procedure for its host.

## What was tested

On one Linux development machine, with rootless Podman (Docker Compose 5 as
the compose provider) and systemd 262. The third and fourth reviews (2026-12-05)
re-ran the container tests on snapshots of the code (fourth: server image
20.6 MB, collector 15 MB, six migrations, enrolment by fingerprint, CSV
import twice, three NetFlow v5 datagrams, healthcheck); the rows marked "earlier"
come from the previous round and were not repeated.

| Test | Result |
|---|---|
| Both images build from the repository with Podman | Yes. Server 20.2 MB, collector 14.7 MB, user 65532, no shell |
| Compose stack: PostgreSQL 18 and the server, read-only root, all capabilities dropped, ports on loopback | Starts; four migrations apply; the CA fingerprint is logged |
| Compose healthcheck `scanit-server healthcheck` | The server is reported healthy; with the database container stopped the check exits 1 ("503"), and passes again once it is back |
| `admin create-user`, `admin create-token --modes flow,import`, `admin zone-policy` inside the server container | Work; `create-token` prints the CA fingerprint; `zone-policy` without flags changes nothing and prints the policy |
| Collector image enrolled against the server image with `SCANIT_TOKEN` and `--ca-fingerprint` | Enrols; a wrong fingerprint is refused before the token is sent; a reused token is refused |
| `import --devices-csv` from the collector image, twice | Two devices; the second import adds no observation and no batch |
| Fifth review, from a snapshot: images (server 20.7 MB, collector 15.2 MB), compose stack healthy with nine migrations, enrolment by fingerprint, CSV import, a VPN access log with accounts, Zeek test logs, three NetFlow v5 datagrams, a one-shot host bundle written on a Linux host and imported | All reached the server; a viewer got the third-party conversation's tool but not its account, an operator and an admin got both. A host bundle written inside the collector container carries no agent identifier (no machine id) and is refused |
| `import --zeek-logs` of the committed Zeek test logs from the collector image (fourth review) | Device facts (Modbus identification, DNP3, DHCP) reach the server; conversations between documentation addresses (192.0.2.0/24) are rejected as outside the site, as designed |
| Collector image running `run --flow-listen 127.0.0.1:<port> --flow-exporters 127.0.0.1` (host network), three NetFlow v5 datagrams sent on loopback | One conversation (TCP 502, modbus, 4,500 bytes, 30 packets, 3 flows) reaches the server after the one-minute bucket closes |
| Login, `/auth/me`, CSRF and origin checks, RPC without a session, collector API without a certificate | Earlier: behave as documented |
| Server and collector binaries as transient user units with the units' system-call filter, address families, `Protect*` settings, `MemoryDenyWriteExecute` and a `LoadCredential` secret | Earlier: run |
| nmap connect scan with service detection under the collector's sandbox settings | Earlier: runs |
| `systemd-analyze verify` on both units and the drop-in | Earlier: clean |

Not tested, because it needs root or hardware that was not available:

- the units installed as system units, with `DynamicUser`, `User=`,
  `PrivateUsers`, `PrivateTmp`, `StateDirectory` and the capability
  settings;
- the scan drop-in and nmap SYN scans with `CAP_NET_RAW`;
- SNMP collection against real equipment, and flow export from real
  routers;
- a reverse proxy in front of the user API with `--trusted-proxies` (the
  behaviour was tested through the API test server only);
- Docker as the container engine (only Podman was used), other
  architectures, Windows;
- any job run end to end from the web app to a device.
