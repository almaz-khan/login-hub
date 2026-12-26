# Login hub

One login for every app. The hub is a small OpenID Connect provider at **https://login.almaz.dev**:
apps send people to it, it logs them in (Telegram or a passkey), checks in its database
whether that person may open that app, and sends them back with a code that the app exchanges for
an ID token. The hub never holds app data. The design, its reasons and the phases are in
[`plan.md`](plan.md).

**No personal data in this repo.** People, groups, apps and access live in SQLite on the hub's
Railway volume. The seed for a new database is `private/seed.json` (gitignored).

- **Railway:** project `login-hub` (`3def631d-1da8-42b2-9608-ecb8bb4f4803`), service `hub`,
  `europe-west4`, 1 replica. Health check `/healthz` (60 s), restart on failure (3 retries),
  `Dockerfile` builder: all set on the service, there is no `railway.json`.
- **DNS:** `login.almaz.dev` CNAME → `aku90nm1.up.railway.app`, plus `_railway-verify.login` TXT,
  in Netlify DNS. Apps use `login.almaz.dev`: it is the issuer, baked into every app and token.
- **Image:** `FROM scratch`, ~17 MB: the binary (pure-Go SQLite included) and CA roots.

## Endpoints

| Path | |
| --- | --- |
| `GET /.well-known/openid-configuration` | Discovery: `code` only, `S256` only, `EdDSA`, `client_secret_basic` |
| `GET /jwks.json` | The signing key, plus the old one during a rotation |
| `GET /authorize` | Client and exact redirect URL first (a mismatch shows an error page and never redirects), then PKCE S256, state, nonce, `openid`; logs in if needed; checks access in the database; redirects with a 60-second single-use code and `iss` |
| `POST /token` | Basic auth with the client secret, code, same redirect URL, PKCE verifier → `id_token` (5 min) and an `access_token` nothing accepts |
| `GET /login/telegram`, `GET /callback` | The Telegram login (`/callback` is the redirect URL registered in @BotFather) |
| `GET /login/passkey` | The passkey login page (its one script is allowed by hash) |
| `POST /login/passkey/options`, `POST /login/passkey/verify` | A single-use challenge (5 min), then the signed answer → a passkey proof. Same-origin JSON only |
| `GET /logout` | "Sign out everywhere?"; takes `client_id`, `post_logout_redirect_uri` (listed for that app) and `state` |
| `POST /logout` | Same-origin only (not same-site: every `*.almaz.dev` app is same-site); ends the hub session |
| `GET /enroll[?t=…]`, `POST /enroll/options`, `POST /enroll/verify` | Adding a passkey: with an admin's link (single use, 24 h) or while logged in (see "Give someone a passkey"). Same-origin JSON only |
| `GET /register?t=…`, `POST /register`, `POST /register/options`, `POST /register/verify` | Registering with an admin's link (single use, 1 to 30 days), with Telegram or a passkey. Without a working link there is no registration (see "Let someone register") |
| `GET /admin/…` | The admin UI (SvelteKit, embedded). Admin only, assets included |
| `/admin/api/…` | Its JSON API: people, groups, apps and their secrets, access, notify, registration links, passkey links and removal, the audit log. Admin only, same-origin, JSON |
| `GET /admin/backup` | A consistent copy of the database: the admin (`HUB_ADMIN`) logged in, or `Authorization: Bearer $HUB_BACKUP_TOKEN` |
| `GET /healthz` | `200 ok`, or `503` when anything is missing or broken, so Railway never switches to a hub that would serve nothing |

The ID token: `sub` = the person key (stable, never renamed), `aud` = the client id, `nonce`,
`name`, `auth_time`, `amr` (`telegram`, `passkey`: how they proved it), `telegram_id` when the
person has one, `preferred_username` for a Telegram login.

### Login methods

Each app accepts `telegram`, `passkey` or both. The hub session holds one proof per method (each
valid 180 days), and `/authorize` lets someone through silently only with a proof the app accepts:

- no proof, one method: straight to that method's login;
- no proof, both: a chooser;
- only a proof the app doesn't accept: a step-up page with the app's methods;
- proofs of two different people never add up: the newer login wins;
- a passkey-only app, for someone known but without a passkey: "Passkey needed".

### Passkeys

go-webauthn with p2pvc's rules: discoverable credentials, user verification required, RP ID =
the hub's host (one passkey works for every app). Who logs in is decided by the credential id and
its signature; the user handle isn't signed and some password managers alter it, so it is only
logged. A passkey removed from the database ends its proof in every session at once.

`prompt=none` is supported: `error=login_required` without a proof the app accepts, `error=access_denied`
for someone not allowed.

## Configuration

Railway variables on `hub`:

| Variable | |
| --- | --- |
| `PUBLIC_URL` | `https://login.almaz.dev`: the issuer, no trailing slash |
| `HUB_SIGNING_KEY` | Ed25519 seed, base64 (`go run ./cmd/hub keygen`). Only here, never in the database or git |
| `HUB_SIGNING_KEY_OLD` | Only during a rotation (below) |
| `SESSION_SECRET` | 32+ characters (`openssl rand -hex 32`). Changing it logs everyone out of the hub |
| `TG_CLIENT_ID`, `TG_CLIENT_SECRET` | The bot's OpenID Connect client, from @BotFather (Running Club's bot). Both or neither: without them Telegram login is off and passkeys still work |
| `TG_BOT_TOKEN` | Optional: the bot messages the `notify` person about refused attempts (they press Start in the bot once) |
| `TG_AUDIENCE` | Optional: Telegram's ID token `aud`, if it isn't `TG_CLIENT_ID` |
| `HUB_ADMIN` | The person key that is admin: the admin UI and backups |
| `HUB_ADMIN_LINK` | `1` only when the admin has lost every passkey (below) |
| `HUB_BACKUP_TOKEN` | 32+ characters, for `scripts/backup.sh` |
| `HUB_SEED` | Only until the first start on a new database (`scripts/seed.sh`) |
| `DATA_DIR` | `/data`: the volume, holding `hub.db` |
| `RAILWAY_RUN_UID` | `0`: Railway mounts the volume as root, and the image's own user (65534) couldn't write to it |

In @BotFather (Bot Settings → Login Widget), the bot's allowed URLs must include both the hub's
origin, `https://login.almaz.dev`, and its callback, `https://login.almaz.dev/callback`. With only the
callback, Telegram's login page answers «redirect_uri required».

### The database

SQLite (`modernc.org/sqlite`, no CGO) at `$DATA_DIR/hub.db`, with foreign keys and WAL. Numbered
migrations run at start (`PRAGMA user_version`); a database from a newer hub, a failed migration
or a failed `quick_check` serves nothing. So does a database without people (never seeded); apps
can be added later in the admin UI.

| Table | |
| --- | --- |
| `people` | `key` (= `sub`), `name`, `telegram_id` (unique, optional), `last_seen_at`, `webauthn_handle` |
| `passkeys` | Credential id, go-webauthn's credential JSON (public key, flags, counter), person, label, `last_used_at` |
| `challenges` | WebAuthn challenges: single use, 5 minutes |
| `enrollments` | Passkey links: only the token's hash, the person, who made it, expiry, when used |
| `invites`, `invite_groups` | Registration links not used yet: only the token's hash, the groups they give, expiry |
| `groups`, `group_members` | Groups of people; deleting a person or renaming a group cascades |
| `apps`, `app_urls` | Client id, name, `secret_sha256`, login methods; exact redirect and logout URLs |
| `app_access` | A person or a group per row, never both |
| `settings` | `notify`: the person the bot messages |
| `audit` | When, who, what changed |

### The seed

```json
{
  "notify": "<person key>",
  "people": { "<person key>": { "name": "…", "telegram": "<Telegram id>" } },
  "groups": { "club": ["<person key>"] },
  "apps": {
    "<client id>": {
      "name": "Shown on the No access page",
      "redirect_uris": ["https://app.almaz.dev/auth/callback"],
      "post_logout_redirect_uris": ["https://app.almaz.dev/"],
      "login": ["telegram"],
      "secret_sha256": "<from go run ./cmd/hub secret>",
      "allow": ["group:club", "<person key>"]
    }
  }
}
```

`go run ./cmd/hub check` checks `private/seed.json` the way the hub does. Unknown keys, an unknown person
or group, a redirect URL that isn't https (http only for `localhost`), a duplicate Telegram id or a
missing secret hash refuse the whole seed, with every reason listed. Person keys are what apps see
as `sub`: never rename one.

## Runbooks

### Deploy

```sh
scripts/deploy.sh   # clean checkout; vet, lint, tests, smoke test in Docker; railway up
```

### A new database

```sh
scripts/seed.sh            # hub check, then HUB_SEED on Railway (no deploy triggered)
# deploy or restart; the log says «seeded: N people, M apps»
scripts/seed.sh --delete
```

Locally: `go run ./cmd/hub import -db data/hub.db private/seed.json`, then run with `DATA_DIR=data`.

### The admin's first passkey

While the `HUB_ADMIN` person has no passkey, every start writes a link to make one into the log:
`admin: <key> has no passkey yet. Make one here (single use, 24 h): https://login.almaz.dev/enroll?t=…`.
Only someone who can read the Railway log sees it. Open it on your phone or Mac and create the
passkey; from then on, no more links.

If the admin loses **every** passkey, a Telegram sign-in is not enough to make a new one. Set
`HUB_ADMIN_LINK=1` on Railway: the start that follows logs a link like the one above. Use it, delete the
variable, and delete the lost passkeys in the admin UI.

### Backups

```sh
scripts/backup.sh          # ~/Backups/login-hub/hub-<time>.db, newest 30 kept
```

Also turn on Railway's volume backups. Restoring: stop the service, put the file at
`/data/hub.db` on the volume, start it. Without a backup, a lost volume means re-seeding and
re-enrolling every passkey.

### The admin UI

`https://login.almaz.dev/admin`, for the `HUB_ADMIN` person logged in **with a passkey**: Telegram
alone never opens it, and the page offers only "Sign in with a passkey", which asks for the passkey right there.
Four pages: **People** (people, their groups, apps and passkeys, registration and passkey links, who the bot messages),
**Groups**, **Apps** (URLs, login methods, access; a new or rotated client secret is shown once),
**Audit log**. Every change is checked like the seed and audited. The admin can't
delete themselves or their own last passkey.

Its CSP header comes from the hub: `script-src 'self'` plus the hash of SvelteKit's one inline
bootstrap script, `style-src 'self'`, `connect-src 'self'`. Nothing in the UI may set inline styles.

### Let someone register

1. In the admin UI, **People** → "Registration link": pick the groups they should join and how long the
   link works (1, 7 or 30 days), then "Make link". It is shown once; only its hash is stored.
2. Send it. It registers one person; opening it, or a chat app's preview of it, doesn't use it up.
3. They press "Register with Telegram", or type their name and make a passkey, and are in the hub, signed
   in, with whatever the link's groups can open. The bot tells the notify person.

Without groups they are in the hub but can't open anything yet. Unused links are listed there too and can
be deleted. A passkey isn't offered when an app of those groups takes only Telegram, and the other way round.
The person key is made from their name plus random digits, so nobody can get the key (and with it the
app data) of someone else. The link is for new people: someone already in the hub only sees that they're
registered, and it stays unused.

### Give someone a passkey

1. In the admin UI, **People** → "Passkey link" next to the person.
2. Send them the link. It works once, for 24 hours; only its hash is stored.
3. They open it on their device and create the passkey. It's saved at once, logs them in on that
   device, and the bot tells the notify person.

Someone already logged in adds another device from the hub's home page. The admin, and anyone who
already has a passkey, must have signed in with a passkey for that; signed in with Telegram only, they
need a link. Only a person's **first** passkey can be made after a Telegram sign-in alone (never the
admin's: that one starts from the link in the log). To remove a lost device's passkey: "Delete passkey" in the admin UI.

### Add an app

1. In the admin UI, **Apps**: add it with its name, exact callback URL(s), logout return URL(s), login
   methods and who may open it.
2. The UI makes the client secret and shows it once (only its hash is kept). It is hex, so nothing
   needs escaping anywhere.
3. On the app: `OIDC_ISSUER=https://login.almaz.dev`, `OIDC_CLIENT_ID=<client id>`,
   `OIDC_CLIENT_SECRET=<secret>`.
4. In the app:
   - a Go app copies Running Club's login code (go-oidc + oauth2), with
     `Endpoint.AuthStyle = oauth2.AuthStyleInHeader`: auto-detect retries without Basic after
     any error and reports the wrong one;
   - any other stack uses its OIDC library: code flow, PKCE S256, state, nonce, `client_secret_basic`, EdDSA;
   - an app you can't change gets oauth2-proxy in front of it.
5. Logout in the app: clear its own cookie, then redirect to
   `https://login.almaz.dev/logout?client_id=<id>&post_logout_redirect_uri=<listed URL>`.
   If that's a form POST, the app's CSP needs `form-action 'self' https://login.almaz.dev`.

### Give or take access

A change in the database applies at the hub's next `/authorize`, no deploy. Each app re-checks on
its own schedule (Running Club: a page load more than 24 h after the last approval). Running Club
also keeps its own `members.json` as a second check.

### Rotate the signing key

1. `go run ./cmd/hub keygen` → new seed.
2. On Railway: `HUB_SIGNING_KEY_OLD` = the current `HUB_SIGNING_KEY`, then `HUB_SIGNING_KEY` = the
   new one. Deploy. JWKS lists both; go-oidc refetches JWKS when it meets the new `kid`.
3. After 10 minutes (ID tokens live 5), delete `HUB_SIGNING_KEY_OLD` and deploy again.

### Rotate a client secret

In the admin UI, **Apps** → the app → "New secret": the old one stops working at once. Set the new
`OIDC_CLIENT_SECRET` on the app and redeploy it. Logins until then fail, and work on retry after.

### If the hub is down

People already logged in to an app keep using it until that app wants to re-check. New logins and
re-checks fail on the app's "sign-in failed" page.

## Layout

| Path | |
| --- | --- |
| `cmd/hub/` | The binary: serving, and the `keygen`, `secret`, `check`, `import` tools |
| `internal/store/` | SQLite: migrations, the seed, people, apps, access, passkeys, links, the admin's changes and the audit log |
| `internal/hub/` | HTTP: OIDC provider, Telegram and passkey logins, enrollment, logout, the admin API and UI serving, pages |
| `admin/` | The admin UI (SvelteKit); `embed.go` puts its `build/` into the binary |
| `e2e/` | Browser tests: `env/` runs the hub with a fake Telegram and four stub OIDC apps; `tests/` drives them in Chromium (Playwright) |
| `scripts/` | Deploy, smoke test, seed, backup |

## Development

```sh
go test -race ./...     # the whole flow against a fake Telegram, with go-oidc and oauth2 as the apps
golangci-lint run ./...
scripts/smoke.sh        # the image, with throwaway secrets and seed (needs Docker)

cd admin
npm ci && npm run check # svelte-check
npm run build           # into admin/build, which the Go build embeds
HUB_URL=http://localhost:8080 npm run dev   # proxies /admin/api to a local hub; log in there first
```

A hub built without `admin/build` serves "The admin UI isn't built" at `/admin`; the image always builds it.

### Admin UI theme

The admin's colours, fonts, corners, shadows and letter spacing are shadcn's CSS variables in
`admin/src/theme.css`, so a [tweakcn](https://tweakcn.com) theme restyles all of it. The admin is
dark only (`<html class="dark">`), so it shows a theme's dark colours.

```sh
cd admin
npm run theme amethyst-haze                        # a tweakcn theme by name, link or file
npm run ui:add tooltip select                      # shadcn-svelte components, into src/lib/components/ui
```

`npm run theme` rewrites `src/theme.css` and the font link in `src/app.html`; a theme with web fonts
loads them from Google Fonts, and the admin's CSP then allows that. Git has the default back. The
admin's own colours (`--success`, between the `app-tokens` comments in `src/theme.css`) are mixed
from the theme's accent, and `npm run theme` keeps them.

The markup is styled with Tailwind's utilities; the controls are shadcn's (`src/lib/components/ui`),
redrawn as the admin's: Button and Badge with the theme's corners (`default`, `outline`, `destructive`, `link`), Card
as the panels, Input, Textarea, NativeSelect, Checkbox and Table. Import components with `#lib`:
`import { Button } from '#lib/components/ui/button/index.js'`.

### Browser tests

```sh
cd e2e
npm ci && npx playwright install chromium   # once
npx playwright test                         # starts go run ./e2e/env itself
SCREENSHOTS=/tmp/shots npx playwright test  # also saves the admin UI's pages
go run ./e2e/env                            # or just the environment, to click through by hand
```

`go run ./e2e/env` serves the hub at `http://localhost:4455` (seeded: Alice is admin, Bob, Carol
without Telegram), a fake Telegram at `127.0.0.1:4454` whose login page lets you pick the account,
and four stub apps: `127.0.0.1:4461` Telegram only, `:4462` passkey only, `:4463` either, `:4464`
only Bob. The tests run in order against that one database, with Chromium's virtual authenticator
for passkeys, and fail on any CSP violation or page error:

- Telegram login; a second app without the Telegram screen; a denied app and the bot message;
- a passkey-only app without a passkey; adding one; then that app opening silently;
- logout everywhere; the chooser; passkey login; step-up to Telegram;
- the admin UI: people, a passkey link, a new person, a refused edit, groups, apps, the audit log;
- registration by link, with Telegram and with a passkey, each link used once;
- enrollment by link on another device, used once; Bob let in by a group change; an unknown
  Telegram account refused.
