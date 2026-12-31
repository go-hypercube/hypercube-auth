# Hypercube Auth

Configurable email/phone password authentication, browser sessions, opaque or JWT API
tokens, Google/Apple/OpenID Connect sign-in, and optional TOTP MFA.

The plugin owns a minimal `auth_users` table: UUID, creation/update timestamps,
and an optional disabled timestamp. Verified identifiers, passwords, external
accounts, MFA factors, recovery codes, and grants live in separate tables.
Profiles and local membership tables reference the numeric user row ID and expose the public UUID at API boundaries.

## Install and configure

Auth ships as the optional first-party `github.com/go-hypercube/hypercube-auth` module.
Its root package is named `auth`:

```go
import "github.com/go-hypercube/hypercube-auth"
```
It uses the normal plugin lifecycle and installs routes only after explicit registration.

Start from `DefaultOptions()` and supply typed dependencies.

Built-in API messages, browser screens, and email/SMS text use the shared
[application translator](https://github.com/go-hypercube/go-hypercube/blob/main/i18n/README.md). Every built-in message can be
overridden through application catalogs. Standalone services can configure
`Options.Translator`; plugins inherit `app.Options.Translator`. Queued deliveries
capture `Message.Locale`, and custom delivery templates receive that metadata.
Configure the host's encrypted queue first, then register notification and auth
before application setup. This composition enables email delivery; the runnable
example also handles phone delivery when enabled:

```go
options := auth.DefaultOptions()
masters, err := config.AppKeys(applicationConfig) // Persistent APP_KEY and APP_PREVIOUS_KEYS.
if err != nil {
    return err
}
options.EncryptionKeys, err = masters.Derive("auth-encryption")
if err != nil {
    return err
}
options.ProofKeys, err = masters.Derive("auth-proof")
if err != nil {
    return err
}
options.UI = true
options.LoginRedirect = "/auth/account"
var limiters []*sqllimit.Limiter
options.NewRateLimiter = func(namespace string, policy ratelimiter.Policy) (ratelimiter.Limiter, error) {
    limiter, err := sqllimit.New(application.DB(), application.Dialect(), policy, namespace)
    if err != nil {
        return nil, err
    }
    limiters = append(limiters, limiter)
    return limiter, nil
}
sender, err := mail.NewSMTP(mail.SMTPOptions{Address: smtpAddress})
if err != nil {
    return err
}
mailOptions := mail.DefaultOptions()
mailOptions.From = mail.Address{Address: "support@example.com"}
mailOptions.Transport = sender
mailService, err := mail.NewService(mailOptions)
if err != nil {
    return err
}
channel, err := notification.NewMailChannel(notification.MailChannelOptions{
    Transport: mailService, From: mailOptions.From,
})
if err != nil {
    return err
}
notificationOptions := notification.DefaultOptions()
notificationOptions.Channels = []notification.Channel{channel}
notificationOptions.Queue.Enabled = true
notifications, err := notification.New(notification.PluginOptions{Service: notificationOptions})
if err != nil {
    return err
}
authentication, err := auth.New(options)
if err != nil {
    return err
}
if err := application.UsePlugin(authentication, notifications); err != nil {
    return err
}
```

Apply migrations with the existing application migration lifecycle
(`Setup`, then `MigrateAllUp`). Serving traffic does not automatically migrate.
The factory above uses `sqllimit` for
`github.com/go-hypercube/hypercube-ratelimiter-sql` and `ratelimiter` for the
framework's `ratelimiter` package. `Setup` constructs the four limiters. During
deployment migration, also call `limiters[0].Migrate(ctx)` with a bounded context;
all SQL limiter instances share one schema. The runnable example's `-migrate`
command installs auth, rate-limiter, and persistent queue schemas.
Default SQL storage supports PostgreSQL, MySQL/InnoDB, and SQLite. Enable SQLite
foreign keys and use WAL, a busy timeout, and `_txlock=immediate` with the
`mattn/go-sqlite3` driver.

Copy `examples/auth/.env.example` to `.env`, configure SMTP, and generate a persistent
32-byte `APP_KEY` with `openssl rand -base64 32`. `APP_PREVIOUS_KEYS` is a JSON array
of previous base64 masters, initially `[]`. The example derives separate
`auth-encryption`, `auth-proof`, `csrf`, and `job-payload` keys from these masters.
It requires no additional auth or job-payload secret settings. Never generate a
replacement master during startup. The example maps configuration into typed
options; auth services do not read environment settings.
Then run the included SQLite example:

```sh
go run ./examples/auth -migrate
go run ./examples/auth
```

The example enables the bundled forms at `/auth/login`, `/auth/register`,
`/auth/password/reset`, and `/auth/account`. Its memory cache is for local
development; production instances should share a session cache. Its rate limits
use SQL and are shared by instances using the same database and namespaces.

## Protect routes and consume users

```go
site.API("/api", func(r *web.Router) {
    r.Get("/profile", func(c *web.Context) error {
        principal, _ := auth.Current(c.Request.Context())
        return c.JSON(200, map[string]string{"user_id": principal.UserID})
    }).Middleware(auth.RequireAuth(auth.BearerGuard))
})

site.Web(func(r *web.Router) {
    r.Get("/billing", billing).
        Middleware(auth.RequireAuth(auth.SessionGuard),
            auth.RequireVerified(auth.Email),
            auth.RequireMFA(),
            auth.RequireRecentAuth())
})
```

Use `Load(guard)` for optional authentication and `Guest(guard)` for guest-only
routes. Requirement middleware follows `RequireAuth`; it never authenticates a
pending MFA challenge. Browser routes read cookies only. API routes read the
Bearer authorization header only.

With custom browser screens, GET `/auth/csrf` first, retain its cookie, and send
the returned `csrf_token` in `X-CSRF-Token` on subsequent browser mutations.

Dependent plugins declare `plugin.DependencyDesc{ID: "auth", Version: "v0.1.0"}`
and resolve `auth.UserDirectory` or `*auth.Service` from the shared container.
The context principal contains the stable user ID, grant ID, authentication
method, and authentication/MFA timestamps.

## Features and defaults

| Typed option | Default |
| --- | --- |
| `Email`, `Registration`, `Web`, `API` | true |
| `Phone`, `UI` | false |
| `MFA` | `disabled`; also `optional`, `required` |
| `SessionLifetime` | 2h |
| `RememberLifetime` | 720h |
| `AccessLifetime` | 15m |
| `RefreshLifetime` | 720h, absolute per grant |
| `ChallengeLifetime` | 10m |
| `RecentLifetime` | 5m |
| `ChallengeAttempts` | 5 unsuccessful attempts |
| `IdentifierRateLimit.Limit` / `IPRateLimit.Limit` | 5 / 30 |
| `MFAEnrollmentRateLimit.Limit` | 5 |
| `IPRateLimit.Algorithm`, `IdentifierRateLimit.Algorithm`, `MFAEnrollmentRateLimit.Algorithm` | `fixed_window` |
| `IPRateLimit.Period`, `IdentifierRateLimit.Period`, `MFAEnrollmentRateLimit.Period` | 1m |
| `ResendCooldown` | 1m |
| `HashConcurrency` | 4 per process |
| `notification.Options.Timeout` | 10s (shared notification setting) |
| `WebPrefix` / `APIPrefix` | `/auth` / `/api/auth` |

Supply `EncryptionKeys` and `ProofKeys` together, derived with the distinct purposes
shown above. New ciphertext and proofs use the active master; retained masters
allow previous data to be read. Explicit raw `Keys` and `ActiveKey` remain supported
when purpose-derived sets are omitted. Keep those raw keys while their records
remain retained; changing configuration does not convert existing records.

## Rotate retained authentication keys

First distribute the new master in `APP_PREVIOUS_KEYS` to every instance while
keeping the current `APP_KEY` active. Once every reader knows the prepared key,
promote it to `APP_KEY` and retain the old master in `APP_PREVIOUS_KEYS`. Keep a
secure backup of every required master. Run explicit
maintenance after application Setup; migration and application Boot are not
required by the maintenance command:

```sh
hypercube command run reencrypt-keys --namespace auth -- --dry-run --batch-size 100 --timeout 2m
hypercube command run reencrypt-keys --namespace auth -- --batch-size 100 --timeout 2m
```

The equivalent API is `service.ReencryptKeys(ctx, auth.ReencryptOptions{DryRun:
true, BatchSize: 100, Timeout: 2 * time.Minute})`. Defaults are 100 records per
transaction and an overall two-minute timeout; the maximum batch size is 1000.
The optional `KeyRotationStore` capability is implemented by `SQLStore` for
PostgreSQL, MySQL/InnoDB, and SQLite. Custom stores without it return
`ErrUnavailable`; custom implementations must honor cancellation and the
transactional contract documented on the interface.

Maintenance re-encrypts TOTP secrets and live OAuth verifier/code ciphertext.
It locks rows and conditionally updates only ciphertext columns, preserving
factor state and challenge attempt counters. It visits records up to a captured
numeric ID per table, so new inserts cannot make a run unbounded. Each batch is
atomic; earlier batches remain committed if a later batch fails or the deadline
expires. Rerun safely until `Updated` is zero. `Scanned` and `Updated` describe
completed batches; `WouldUpdate` reports dry-run candidates. Reports and errors
exclude identifiers, secrets, ciphertext and collaborator error text.

`PreviousProofs` counts live challenge hashes that still depend on an inactive
proof key. HMAC proofs cannot be re-encrypted: retain previous masters until
these challenges expire or are consumed. A dry run still authenticates existing
ciphertext and fails if a required key is missing or ciphertext is corrupt.
Do not remove prior masters until ciphertext migration succeeds, live proofs no
longer need them, and other application consumers (including queued jobs and
CSRF cookies) have completed their own retention/rotation requirements. Removing
a required master makes retained data unavailable; auth never silently removes
MFA or resets application data.

Email is trimmed and lowercased; provider-specific aliases are not stripped.
Phones must use international `+countrycode...` notation. Passwords contain
15–128 Unicode characters, without trimming or normalization. Argon2id defaults to
19 MiB, two iterations, and one lane; configure `Argon2id` or supply a
`PasswordHasher` for different policies or legacy hashes.

Registration verifies ownership before creating the user/password. Both verified
identifiers on one user share the same password. Adding a password to an OAuth
account requires recent authentication and a verified local identifier.
Password recovery never creates a password for an OAuth-only account.

Credential changes revoke grants and pending challenges. MFA enrollment must be
confirmed before becoming active; enrollment also revokes older grants.
Recovery codes are shown once, stored as hashes, and consumed atomically.
Disabling the enrollment feature does not bypass an already-enrolled factor.
Lost passwords do not remove MFA. Recovery without any remaining factor belongs
to an application-defined support process.

## Rate limiting

`Options.NewRateLimiter` is required for both plugin and standalone services.
Auth constructs each rule once per service and calls the returned
`ratelimiter.Limiter` with cost one:

| Namespace | Option | Default policy |
| --- | --- | --- |
| `auth/ip` | `IPRateLimit` | Fixed window: 30 per minute |
| `auth/identifier` | `IdentifierRateLimit` | Fixed window: 5 per minute |
| `auth/mfa-enroll` | `MFAEnrollmentRateLimit` | Fixed window: 5 per minute, per account |
| `auth/resend` | `ResendCooldown` | Sliding window: one send per minute |

The first three options are core `ratelimiter.Policy` values. Start from
`DefaultOptions()` and set each rule's algorithm, limit, period, and optional
burst independently. For example:

```go
options := auth.DefaultOptions()
options.IPRateLimit = ratelimiter.Policy{
    Algorithm: ratelimiter.TokenBucket,
    Limit: 30,
    Period: 2 * time.Minute,
    Burst: 10,
}
options.IdentifierRateLimit = ratelimiter.Policy{
    Algorithm: ratelimiter.SlidingWindow,
    Limit: 5,
    Period: 5 * time.Minute,
}
```

Policies are supplied through `IPRateLimit`, `IdentifierRateLimit`, and
`MFAEnrollmentRateLimit`. Each policy is normalized and validated before the
caller-owned factory is invoked. The runnable examples map AUTH_* settings locally.
Resend limiting retains its sliding-window cooldown semantics.

Registration, login, recovery, OAuth/native starts, and password confirmation
share the appropriate IP and identity budgets. Identifier changes also share
an account-wide send cooldown, and destination cooldowns apply across registration,
recovery, and identifier changes. Failed proofs retain their separate,
transactional per-challenge attempt counters.

Supply a factory for the existing SQL, Redis, Valkey, or memory driver and
preserve the requested namespace and policy. Prefix namespaces to isolate
applications sharing a backend. Shared drivers use their backend clock;
`Options.Clock` governs authentication records and proofs. Memory factories must
reuse instances per namespace and policy to share budgets across services, and
can use the driver's injectable clock for deterministic tests.

Admission happens outside retryable auth transactions, with the caller's context
and a maximum of five seconds per check. Denials return `ErrRateLimited` and
HTTP 429. Backend errors stop the operation and preserve the underlying error.
Auth never retries admissions or refunds admitted quota after a later failure.

The application owns driver migrations, connections, and periodic
`DeleteExpired(ctx)` calls; `Service.Cleanup` prunes auth records only.
The example runs an hourly limiter cleanup worker with bounded operations and
cancels and joins it before closing the database. Policy limits must be between
one and one billion, and bursts must be zero or at most one billion. Periods and
`ResendCooldown` must be whole microseconds from 1us to 24h; core policy validation
also enforces algorithm-specific burst constraints.

## API routes

All paths below are relative to `/api/auth`. Equivalent browser operations are
mounted below `/auth`, with CSRF protection and optional HTML responses.
Send JSON to API operations.

| Method and path | Input / purpose |
| --- | --- |
| POST `/register` | `kind`: email/phone, `value`; returns a challenge |
| POST `/register/complete` | `challenge`, `code`, `password` |
| POST `/login` | `kind`, `value`, `password`; browser also accepts `remember` |
| POST `/password/reset` | `kind`, `value`; returns a challenge with a generic response |
| POST `/password/reset/complete` | `challenge`, `code`, new `password` |
| POST `/mfa/complete` | `challenge`, `code`; `recovery: true` for a recovery code |
| POST `/mfa/enroll` | Recent authentication, or an `enroll_mfa` challenge |
| POST `/mfa/confirm` | `code`, plus `challenge` for required enrollment |
| POST `/refresh` | `refresh_token` |
| GET `/me`, `/identifiers`, `/providers`, `/sessions` | Authenticated account data |
| POST `/logout`, `/logout/all` | Current grant / every grant |
| POST `/sessions/revoke` | `id` from session listing |
| POST `/password/confirm` | Current `password`, and authenticator `code` if enrolled |
| POST `/password/change` | New `password`; recent authentication |
| POST `/identifiers/start` | `kind`, `value`, optional `old_id` to replace |
| POST `/identifiers/complete` | `challenge`, `code`; recent authentication |
| POST `/identifiers/remove` | `id`; recent authentication |
| POST `/providers/unlink` | `id`; recent authentication |
| POST `/mfa/recovery`, `/mfa/disable` | Regenerate codes / remove optional MFA; recent authentication |

Login and registration return either a `principal` and API `tokens`, or
`challenge` plus `next: "mfa"` / `"enroll_mfa"`. A challenge is not an access
token. Never grant normal application access while `next` requires verification.

Refresh rotation is strict: clients must serialize refresh requests. Reusing a
refresh token, including a duplicate concurrent request, revokes the entire
grant. All access tokens from that grant then fail immediately.

## Google, Apple, OIDC, and mobile apps

Populate `Options.Providers` explicitly with Google, Apple, or OIDC adapters.
`OIDC` accepts issuer/client credentials, scopes, and a custom HTTP client.
Set `Options.BaseURL` to the externally reachable HTTPS origin.
The runnable example maps its own environment conventions from `.env.example`. Register exact provider callback URLs:

```text
https://app.example.com/api/auth/callbacks/google
https://app.example.com/api/auth/callbacks/apple
https://app.example.com/api/auth/callbacks/oidc
```

External accounts are keyed by provider, issuer, and subject. Provider email
claims do not merge accounts or become local recovery identifiers. Link an
additional provider from an already authenticated account; the last enabled
usable login method cannot be removed.

Browser sign-in starts with POST `/auth/oauth/{provider}`. Linking starts with
POST `/auth/oauth/{provider}/link`. With `UI` enabled, these endpoints render a
handoff page with automatic navigation and a fallback link to the provider.
This ends the form submission before leaving the origin, so Chromium's
`form-action 'self'` policy permits the navigation. Screens use the `same-origin`
referrer policy to support browser CSRF checks without sending referrers to
external providers. Cross-site callbacks are isolated from ordinary browser
routes and cannot establish a session alone: completion must
prove the original browser binding. Apple's POST callback therefore works
without weakening CSRF on application forms.

For system-browser mobile sign-in:

1. Register an exact return URI in `Options.MobileRedirects`.
2. Generate a random PKCE verifier in the app. POST
   `/api/auth/oauth/{provider}` with `redirect_uri` and its S256 `code_challenge`.
3. Open the returned authorization URL.
4. Exchange the returned single-use `code` at `/api/auth/oauth/exchange`,
   including the original `code_verifier`. Process any local MFA challenge.

For native Google/Apple SDKs:

1. Configure trusted audiences through the Google adapter arguments or
   `AppleOptions.NativeClientIDs`.
2. POST `/api/auth/native/{provider}` with `client_id`.
3. For Google, pass the returned `nonce` to the SDK. For Apple, pass
   `nonce_sha256` as the authorization request nonce.
4. POST `/api/auth/native/complete` with `challenge` and `id_token`.
   Apple additionally requires its authorization `code`, which the backend
   exchanges and verifies. Process local MFA before using API credentials.

For native linking, start at the authenticated
`/api/auth/native/{provider}/link` endpoint. Configure Google's backend audience
and any trusted authorized-party client IDs in the native client allowlist.
Apple requires its team ID, key ID, PKCS#8 P-256 private key, web service ID,
and native app IDs. Client secrets are generated as short-lived signed JWTs.

Provider API access/refresh tokens are not retained. Account deletion and
upstream provider revocation are application-coordinated integrations; this
plugin exposes `DisableUser` to immediately deny access while that work runs.

## Customization and operations

- Auth owns message content; `Options.Notifications` supplies encrypted queued delivery.
  Without explicit injection, the auth plugin resolves the notification plugin
  (`notification >= v0.1.0`). Standalone hosts register `service.Jobs()` with
  their encrypted dispatcher before calling `auth.NewService`.
- Shared mail/SMS channels require usable default senders and transports.
  Supply `mail.Options.From` and `Transport`, using `mail.NewSMTP` for SMTP,
  or `sms.Options.From` and `Transport`, using `sms.NewTwilio` for phone delivery.
  Construct only the channels enabled by the authentication options.
- Set `notification.Options.Queue.Enabled` and inject an independent persistent
  protector through `app.Options.JobPayloadEncryption`. Notification jobs require
  encryption even when `payload.Options.RequireAll` is false.
  `notification.Options.Timeout` bounds preparation and dispatch; mail and SMS
  `Options.Timeout` bound their transports. Derive the protector with `job-payload`;
  auth records and proofs use their own purposes from the same master keyring.
- `MailTemplate func(Message) (subject, body string)` and
  `SMSTemplate func(Message) string` customize content only. Mail is plain text;
  recipients, channel selection, expiry, and queue policy remain auth-owned.
- Existing-registration and ineligible-recovery requests enqueue fully rendered
  encrypted no-op snapshots. Workers acknowledge them without provider calls.
  Each request submits once after the transaction commits. Enqueue failures and
  uncertain outcomes return `ErrUnavailable`; committed challenges expire normally
  without automatic resubmission. Worker retries cover only definite transient
  provider failures and always honor the original challenge expiry.
- Email or phone authentication always requires configured notification delivery,
  including when registration is disabled: recovery and identifier verification
  still need the corresponding channel, encrypted queue, and registered jobs.
- Observe delivery through `notification.LifecycleEvent`; auth audit events cover
  authentication outcomes. Events and public errors contain no message content,
  destinations, proof codes, or raw provider errors.
- Replace `Views` using `ViewRenderer`, or JSON responses using `Respond`.
  Disable `UI` when building your own screens.
- `BeforeRegister`, `AllowLogin`, and `RequireMFA` are policy callbacks.
  They must be deterministic, safe for concurrent calls, and free of external
  side effects: transaction retries can invoke policy checks again.
- Subscribe to `auth.Event` through the shared event bus for safe event metadata.
  The plugin installs a structured audit-log subscription. Standalone services
  accept `Options.Events`; nil disables observation. No password, code, or bearer
  token is included. Events are asynchronous and best effort; callback failures
  never change authentication results.
- `ClientIP` defaults to the direct peer address. Supply a resolver that trusts
  only your configured proxy network when deployed behind a proxy.
- `Store` replaces persistence. It must provide serializable, retry-safe
  transactions and idempotent deletion. Custom stores own their migrations;
  default SQL migrations are registered only when the plugin creates its store.
- `DisableUser` is a trusted service operation. The application authorizes
  administrative access and coordinates permanent deletion with dependent plugins.
- Expired state is pruned hourly while the plugin runs. The registered
  `auth/cleanup` command and `Service.Cleanup` also support manual cleanup.
  Shutdown cancels and joins owned workers before releasing application resources.

Applications own notification workers and must cancel and join them before
closing queue/database resources. Auth owns only its hourly cleanup worker with
a 30-second cleanup bound. `Service.Cleanup` and `auth/cleanup` remain available.
The auth and invoice examples install a persistent SQL queue, expose explicit
migration setup, and own all notification workers.

Notification snapshot version 2 requires an explicit `deliver` or `noop`
disposition. Upgrade producers and workers together. Recreate development queues
instead of replaying version-1 jobs. Delivery retains at-least-once settlement;
provider effects are not guaranteed exactly once.

## Verification

```sh
make test
go test -race ./...
make lint
go test ./auth -run TestSQLIntegration -v \
  -postgres-dsn='postgres://hypercube:localtest@127.0.0.1:15432/hypercube_test?sslmode=disable' \
  -mysql-dsn='hypercube:localtest@tcp(127.0.0.1:13306)/hypercube_test?parseTime=true&loc=UTC'
```

Alternatively set `POSTGRES_DSN` and `MYSQL_DSN`.
Database integration tests require databases without existing auth tables.
They create and remove only their own auth tables and limiter rows, leave the
shared limiter schema installed, and leave containers running.
Unit/protocol tests use SQLite, deterministic clocks, and local signed OIDC
test servers; production Google/Apple credentials are not needed.

## Shared session data

The application supplies `application.Sessions()` to auth by default. Override
`auth.Options.Sessions` for separate API data storage. Browser data uses the
web server's provider. Both expose string keys and string values through
`c.Session()`. `Get` returns `(string, bool)` so empty values remain distinguishable.

The plugin scope receives the application's session provider and translator
through constructor options and exposes them through `Sessions()` and
`Translator()`. These core dependencies use private fields rather than container
bindings. Auth still registers `*auth.Service` and `auth.UserDirectory` in the
shared container for middleware and dependent plugins.

`auth.RequireAuth(auth.BearerGuard)` validates the access token and current SQL
grant before attaching session data. Data is addressed by the stable grant ID,
so access-token refresh preserves it. Grant revocation, MFA requirements, and
disabled users are still checked against auth storage on every request, even
when general session data is cached. Data may remain stored until expiry after
revocation, but auth routes cannot access it. Use `Service.SessionData(ctx,
principal)` for the same checked access outside HTTP.

```go
r.Get("/preferences", func(c *web.Context) error {
    data, err := c.Session()
    if err != nil { return err }
    data.Put("language", "ar")
    return c.NoContent()
}).Middleware(auth.RequireAuth(auth.BearerGuard))
```

Auth middleware attaches data itself; `web.BearerSessions` is for credentials
issued directly by the general session provider and is not needed on auth routes.

Set `auth.Options.AccessTokens` to a `session.TokenStrategy` to select a custom
access token format. Derive `session-jwt` from the application master keyring and
pass it to `session.NewJWTKeyTokens(keys, issuer, audience)` for HS256 JWTs with
retained-key verification. Standalone integrations may inject a raw secret through
`session.NewJWTTokens`. JWT access tokens
still have hashed records in the auth database and require an active grant.
Refresh tokens remain opaque, single-use credentials with transactional replay
detection. Password reset, OAuth challenges and MFA codes retain their existing
purpose-specific generation and validation.

Standalone `NewService` callers supply `Options.Sessions` if they need session
data. Application registration supplies it automatically. See
[shared sessions](https://github.com/go-hypercube/go-hypercube/blob/main/session/README.md) for storage selection and its consistency
limits. The auth database remains required even with cache-only session data.

## SQL schema and datetime conventions

SQL stores select native types using `database.Dialect`: PostgreSQL uses
`TIMESTAMPTZ(6)` and `JSONB`; MySQL uses `DATETIME(6)` and `JSON`; SQLite uses
fixed-width UTC datetime text and JSON-validated text. Instants are normalized to
UTC and truncated to microseconds. MySQL connections must use
`parseTime=true&loc=UTC`, for example:

```text
hypercube:localtest@tcp(127.0.0.1:13306)/hypercube_test?parseTime=true&loc=UTC
```

Public account IDs use PostgreSQL `UUID`, MySQL ASCII `CHAR(36)`,
and SQLite `TEXT` in `public_id`. Row identities and internal references use signed 64-bit integers. Opaque grant IDs and credential hashes remain case-sensitive
strings. Auth datetime fields use `time.Time`, or `*time.Time` when optional;
SQL NULL represents missing timestamps. JSON datetime fields are RFC3339 strings,
with existing omission rules retained. Counters and `expires_in` remain integers.

The development `001_auth` migration defines this schema for fresh installations.
Recreate existing development auth tables and reset the corresponding auth
migration history before applying it. There is no conversion of the previous
integer datetime schema, and store construction never changes or resets tables.
Auth no longer creates `auth_rates`; rate state belongs to the selected limiter
driver, so recreate development schemas when switching from the old rate buckets.

## Translation ownership

The plugin bundles its own English and Arabic `auth.*` catalogs. Registering it
loads them automatically before any plugin registration hook. The application
translator is shared by routes and authentication middleware;
application catalog overrides take precedence over all plugin defaults.

Standalone `NewService` composes auth defaults beneath `Options.Translator`.
`auth.Catalogs()` exposes the embedded JSON filesystem for independent translator
composition with `translator.WithDefaults(auth.Catalogs())`. Builders capture the
originating matched locale and auth translator, then render before enqueueing.
Workers need neither auth builders nor auth catalogs; replacement workers deliver
only the completed encrypted snapshot. `Message.Locale` is the immutable content
customization input's originating language.


## Development and CI

Keep this checkout beside `go-hypercube`, `hypercube-ratelimiter-memory`, and
`hypercube-ratelimiter-sql`; the development module uses local replacements for
these siblings. CI checks out that layout and runs tests with PostgreSQL and MySQL.
Pin real core and driver versions and remove local replacements before publishing
an installable module release.

```sh
make test
make lint
go test -race -count=1 -timeout=5m ./...
```

SQLite tests always run. Set `POSTGRES_DSN` and `MYSQL_DSN` to dedicated empty test
databases to include live database tests. Unset variables skip those cases;
configured unreachable services fail. MySQL requires `parseTime=true&loc=UTC`.
The suites refuse pre-existing auth tables and only clean up records they own.

Shared application cache and queue are optional. Injected resources remain caller-owned. API session attachment requires a valid auth override or application session provider. Browser session requirements are checked by web handler preparation. Dependency failures preserve `auth.ErrUnavailable` and shared session/queue error identities.

The core testing helpers are exercised by
[`TestTestingHelpersRealCredentialsParallel`](testing_helpers_test.go). It reuses
the SQLite and notification fixtures, starts the real auth plugin with `apptest`,
and sends bearer credentials, browser cookies, and CSRF tokens through the normal
HTTP middleware with `webtest`. Parallel cases use the same account identifier
while checking separate databases, cache entries, notification state, and revoked
credentials.


## SQL row identities during development

Framework and bundled example tables use a database-generated signed 64-bit `id`
primary key. PostgreSQL uses `BIGINT GENERATED ALWAYS AS IDENTITY`, MySQL uses
`BIGINT AUTO_INCREMENT`, and SQLite uses `INTEGER PRIMARY KEY AUTOINCREMENT`.
Public UUIDs and opaque record identifiers remain unique secondary identifiers
(`public_id`); derived hashes use named lookup columns. Internal relationships
use numeric foreign keys. Standalone authorization subjects and notification
recipients remain external strings. Public Go fields, routes, and JSON IDs keep
their existing meaning. Notification pagination still orders by public delivery ID.

These initial schemas replace the development schemas; no backfill is provided.
Before using them with an existing development database, deliberately reset or
recreate that disposable database and reapply migrations and seeders. Back up any
needed data first. Startup does not automatically erase or convert existing data.
Generated IDs increase for successful sequential inserts, but need not be gapless
or reflect transaction commit order. Upserts retain the existing numeric identity.

## Developer workbench

Call `RegisterInspector(inspector)` before application setup to register this
module's typed event adapter. Construct the inspector before the app and call
`inspector.Attach(app)` before `Setup`. The workbench requires an application
redactor and explicit route authorization; see the core `inspect` package.

The adapter uses the existing credential-free events. It includes event name,
authentication method and safe user/session identifiers, subject to application
redaction. Failed logins appear in failure filters. Credentials, account objects,
passwords, tokens and challenges are never serialized by this adapter.
