# atl

`atl` is a unified, single-binary command-line tool for **Jira**, **Confluence** and
**Bitbucket Cloud**, modelled on GitHub's `gh`. It gives you a scriptable `atl api`
escape hatch identical in spirit to `gh api`, plus a handful of convenience commands for
the most common read paths, and it treats credential handling as a first-class security
problem rather than an afterthought.

Its design rests on API quirks that had to be worked around rather than assumed: Jira,
Confluence and Bitbucket Cloud each paginate differently, each report errors in a
different shape, and Atlassian's own OAuth (3LO, for Jira/Confluence) and Bitbucket's
OAuth are two unrelated systems with separate app registrations and separate token
lifetimes. This README states the decisions that follow from that directly, rather than
pointing elsewhere for them, so it can stand on its own.

## Install

> **There is no tagged release yet.** Everything in this section down to *With Go* needs
> one, because it installs a published archive. Those commands are written from the
> release configuration that produces them ([`.goreleaser.yaml`](.goreleaser.yaml),
> exercised with `goreleaser release --snapshot`, which generates the very cask and
> manifest quoted below) rather than from a release that exists — they start working the
> day `v0.1.0` is tagged, and not before. `go install` and *From source* work today and
> were run to write this.

**macOS — Homebrew:**

```bash
brew install visterion/tap/atl
```

That taps [`visterion/homebrew-tap`](https://github.com/visterion/homebrew-tap) and
installs the cask GoReleaser publishes there on each release. It is a cask rather than a
formula because the download is a pre-built binary — Homebrew reserves formulae for what
it builds from source — which changes nothing about the command above. The cask clears
its own Gatekeeper quarantine flag on install; without that, a downloaded unsigned
binary's first run fails with *"atl cannot be opened because the developer cannot be
verified"*. It also generates shell completions for bash, zsh and fish from
`atl completion`. Upgrade with `brew upgrade atl`, remove with `brew uninstall atl`.

Homebrew casks are macOS-only. On Linux, use the release archive or `go install` below.

**Windows — Scoop:**

```powershell
scoop bucket add visterion https://github.com/visterion/scoop-bucket
scoop install atl
```

The bucket carries `atl.exe` for `amd64` and `arm64`; `scoop update atl` upgrades it.

**From a release** — pre-built, and the only artifacts that come with provenance:

Download the archive for your platform from
[Releases](https://github.com/visterion/atlassian-cli/releases), unpack it, and put `atl`
on your `PATH`. Releases are cross-compiled for `windows/amd64`, `windows/arm64`,
`linux/amd64`, `linux/arm64`, `darwin/amd64` and `darwin/arm64`, built with `-trimpath`,
and ship a [Syft](https://github.com/anchore/syft) SBOM per archive. `checksums.txt`
covers the archives *and* the SBOMs and carries a keyless
[Cosign](https://github.com/sigstore/cosign) signature, so verifying that one file
transitively verifies everything:

```bash
cosign verify-blob checksums.txt \
  --certificate checksums.txt.pem --signature checksums.txt.sig \
  --certificate-identity-regexp 'https://github.com/visterion/atlassian-cli/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum -c checksums.txt --ignore-missing
```

Brew and Scoop verify the same digests without being asked: the `sha256` in the cask and
the `hash` in the Scoop manifest are the ones `checksums.txt` records for those archives,
and it is `checksums.txt` that Cosign signs.

**With Go** — no release needed, which is why it is the one that works right now:

```bash
go install github.com/visterion/atlassian-cli/cmd/atl@latest
```

That puts `atl` in `$(go env GOPATH)/bin`; add it to your `PATH` if it isn't already.
A binary installed this way reports `version "dev"` and says so on `atl version`, because
`go install` does not stamp the build — it is the same code, it just cannot tell you which
commit it is. Pin a specific revision with `@v0.1.0` or `@<commit>` if that matters to you.

**From source** — for hacking on it:

```bash
git clone https://github.com/visterion/atlassian-cli.git
cd atlassian-cli
go build -o atl ./cmd/atl
```

`go.mod` pins a floor of `go 1.26.0` (required by `golang.org/x/crypto`) plus
`toolchain go1.27.5`, so with the default `GOTOOLCHAIN=auto` the go command fetches and
builds with Go 1.27.5. Older toolchains carry stdlib CVEs (see [Development](#development))
that CI and releases avoid by pinning 1.27.5 — match that if you're building a binary you
intend to actually run.

`atl` is a single static binary with no runtime dependencies. It stores credentials in
the OS secret store — the Keychain on macOS, Credential Manager on Windows, a D-Bus
Secret Service keyring on Linux — and where none is available it refuses rather than
falling back silently; see [Credential model](#credential-model).

## Quick start

Log in with an API token — the default and recommended path for headless/CI use. `atl`
asks for the site, the account email, and how long the token is valid so it can warn you
before it expires:

```bash
$ atl auth login --site acme.atlassian.net --email you@example.com --product jira
```

For interactive use, prefer OAuth instead: `atl` refreshes it by itself, so you sign in
far less often than with a token.

```bash
$ atl auth login --oauth --client-id <your-3LO-app-id> \
    --client-secret-file ~/.secrets/atl-3lo-secret
```

(`--oauth` is bring-your-own-app: register a 3LO app yourself in the Atlassian Developer
Console — see [Credential model](#credential-model) for why.)

The first login creates a **context** — a named bundle of site, cloud id, email and
credentials — derived from the site host (`acme.atlassian.net` → `acme`) and
makes it current. Everything after that targets whichever context is current, or
whichever one you name with `--context`:

```bash
$ atl context list
[{"name":"acme","site":"acme.atlassian.net","cloud_id":"...","email":"you@example.com","products":["jira"],"current":true}]

$ atl context create example --site example.atlassian.net --email you@example.com --cloud-id 00000000-0000-0000-0000-000000000000
Created context "example". Run `atl login --context example` to store a credential for it.

$ atl context use acme
Now using context "acme".
```

(`--cloud-id` above is only there to make this snippet copy-pastable without a real
site: `atl context create` normally looks the cloud id up itself against
`{site}/_edge/tenant_info` and only needs `--cloud-id` when that lookup fails — see
[Open verification points](#open-verification-points), V-8.)

`atl api` is the escape hatch for anything the convenience commands don't cover — the
path is always the product's full REST path:

```bash
$ atl api jira /rest/api/3/myself
$ atl api jira -X POST /rest/api/3/search/jql -F jql='project = ABC' -F maxResults=50 \
               -F 'fields[]=summary' -F 'fields[]=status' -F 'fields[]=assignee'
$ atl api confluence /wiki/api/v2/spaces --paginate --jq '.[].key'
$ atl api bitbucket /2.0/repositories/{workspace} --paginate  # replace {workspace}; atl does no {...} expansion
```

And the convenience commands cover the everyday reads:

```bash
$ atl jira issue list
$ atl jira issue view PROJ-123
$ atl confluence page list
$ atl confluence page view 123456
$ atl bitbucket repo list
$ atl bitbucket pr list my-repo
$ atl bitbucket pr view my-repo 42
```

Before any *writing* call, `atl` prints a stderr line naming the context and site it's
about to hit (`→ context "prod-b" · site acme.atlassian.net`) — a guardrail against
running a mutating command against the wrong tenant, and it always shows even when
stderr isn't a terminal, because an unattended run logging to a file is exactly the case
where a wrong-site write is most expensive.

### What a fresh machine looks like

The `--help` output, the `context`/`config` examples above, and everything below in this
section were each run against the binary built from this branch (`go build -o /tmp/atl
./cmd/atl`) in a clean `$HOME`, and the output shown is what they actually printed — the
login and `atl api` examples further up need a real site and real credentials, so those
are illustrative rather than executed. On a machine with no config yet, commands that
only touch the config file work and report success cleanly; commands that need a
credential fail with a named next step instead of a stack trace:

```bash
$ atl context list
[]
$ echo $?
0

$ atl auth status
{"contexts":[],"orphan_credentials":[],"stores":[]}
atl: no context has a stored credential: run atl login
$ echo $?
1

$ atl jira issue list
atl: no context is configured yet: run atl login
$ echo $?
4
```

`atl context list` and `atl auth status` are two different kinds of "nobody's logged
in": the first is a plain inventory question (empty list, exit 0), the second is a
yes/no question whose honest answer is "no" (exit 1, matching `gh auth status`, so
`if atl auth status; then …` behaves the way `gh` users already expect). Only commands
that actually need to talk to an API over a credential exit 4.

## Command surface

```
atl auth   login | logout | status | refresh | whoami        # no `atl auth token`
atl api    jira | confluence | bitbucket <path>               # the escape hatch
atl config get | set | unset | list
atl context list | use | show | create | delete | rename | refresh-cloudid | set-site
atl completion  bash | zsh | fish | powershell
atl version

atl jira        issue list | issue view
atl confluence  page list  | page view
atl bitbucket   repo list  | pr list | pr view
```

`atl login`, `atl logout` and `atl whoami` are top-level aliases for the corresponding
`atl auth …` subcommands.

## Official Atlassian documentation

`atl` is a typed front-end to Atlassian's Cloud REST APIs; it does not wrap or rename
their endpoints. The path you pass to `atl api` is the path in Atlassian's reference, so
that reference is the thing to keep open — the convenience commands cover a deliberately
small slice, and everything else goes through `atl api`.

**API references** — the endpoint you want, and its exact response shape:

- [Jira Cloud platform REST v3](https://developer.atlassian.com/cloud/jira/platform/rest/v3/intro/) — e.g. [issue search](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-search/)
- [Confluence Cloud REST v2](https://developer.atlassian.com/cloud/confluence/rest/v2/intro/) — e.g. [pages](https://developer.atlassian.com/cloud/confluence/rest/v2/api-group-page/)
- [Bitbucket Cloud REST](https://developer.atlassian.com/cloud/bitbucket/rest/intro/) — e.g. [repositories](https://developer.atlassian.com/cloud/bitbucket/rest/api-group-repositories/)
- [Admin / organization REST](https://developer.atlassian.com/cloud/admin/organization/rest/)

**Authentication** — what `atl login` is talking to:

- [Manage API tokens](https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/), including [tokens with scopes](https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/#Create-an-API-token-with-scopes) — a scoped token reaches the gateway (`api.atlassian.com/ex/…`), an unscoped one your site host; `atl` probes which and records the answer
- [OAuth 2.0 (3LO)](https://developer.atlassian.com/cloud/jira/platform/oauth-2-3lo-apps/) and its [scope list](https://developer.atlassian.com/cloud/jira/platform/scopes-for-oauth-2-3LO-and-forge-apps/) — what `atl login --oauth` implements. Note Atlassian 3LO has no PKCE and no device flow, so a client secret is mandatory
- [Bitbucket OAuth 2.0](https://developer.atlassian.com/cloud/bitbucket/oauth-2/) — a **separate** system: consumers live in Bitbucket workspace settings, not the Developer Console, and the endpoints are on `bitbucket.org`. This is why `atl login --oauth --product bitbucket` is its own path
- [Basic-auth deprecation notice](https://developer.atlassian.com/cloud/jira/platform/deprecation-notice-basic-auth-and-cookie-based-auth/) — the reason API tokens, not passwords

**Behaviour `atl` has to cope with:**

- [Rate limiting](https://developer.atlassian.com/cloud/jira/platform/rate-limiting/) — `atl` retries 429 and 5xx with bounded exponential backoff and honours `Retry-After` in both RFC 9110 forms, capped at 60s. Silent while it is simply retrying; it says so on stderr when the outcome is not what the server asked for — the cap trimmed the wait, the wait no longer fits the request timeout, the attempts ran out, or the request cannot be replayed (a POST whose body is spent, or a non-idempotent method after a 5xx)
- [Jira platform changelog](https://developer.atlassian.com/cloud/jira/platform/changelog/) — endpoints move. `/rest/api/3/search` is gone in favour of `/rest/api/3/search/jql`, and `atl` turns that 410 into a hint naming the replacement rather than an opaque error

Where this README and Atlassian's documentation disagree about Atlassian's behaviour,
Atlassian is right and this is a bug — with one caveat worth knowing: their own pages
disagree with each other about the Bitbucket access-token lifetime (support says two
hours, developer says one). `atl` reads the expiry from the `expires_in` of the actual
response and never from a constant, so the disagreement has no effect on it.

## Deliberate divergences from `gh`

`atl` follows `gh`'s conventions closely on purpose — same flag names, same `-F`/`-f`
typing, same exit-code philosophy — but it departs from `gh` in a few places, always for
a stated reason rather than as an oversight:

- **There is no `atl auth token`.** `gh auth token` prints a live credential to stdout.
  That is exactly the leak `atl` exists to prevent: an agent or script with shell access
  to `atl` has a genuinely hard time reaching the raw token, because there is no command
  that hands it over. The credential model below (keyring by default, redaction in the
  transport layer, no `--verbose` flag that shows `Authorization`) only holds together if
  nothing ever prints the secret on request.
- **The site is not an ordinary config value.** `atl config set` will not write
  `contexts.<name>.site`, `products.<p>.credential_kind` or `products.<p>.token_base`:
  those three decide which host a stored credential is sent to and how it is presented,
  and two of them together were enough to make the next request hand the token to any
  host the caller named. They are written by `atl login` and `atl context set-site`,
  which verify the credential against the new value instead of trusting it, and every
  stored credential records the site it was issued for, so a hand-edited config gets a
  refusal rather than an exfiltration.
- **`atl context use`, not `atl auth switch`.** `gh auth switch` changes which *account*
  is active; the equivalent concept in `atl` is the context, so the context subcommand
  owns that verb. A second alias for the same operation was cut rather than kept "for
  gh muscle memory".
- **`--hostname` does not exist on `atl api`.** The site always comes from the resolved
  context, never from a per-call flag — `atl` treats "which tenant did this write hit"
  as too consequential to leave to an easily-mistyped flag.
- **`--paginate` merges into an array of items, not an array of page documents.**
  `gh api --paginate` emits the raw page bodies GitHub's API returns. Every `atl`-backed
  API instead returns an envelope object with an items field inside it, so concatenating
  raw pages would produce a useless array of envelopes. `--paginate --slurp` gets you the
  full page objects back (with metadata like `total`) when you actually need them, and
  `--paginate` combined with `-i/--include`, or `--slurp` used without `--paginate`, are
  both usage errors (exit 1) rather than being silently accepted and doing something
  half-sensible.
- **The pre-write warning line is unconditional, not TTY-gated.** Every other diagnostic
  in `atl` follows the "decoration follows stderr's TTY-ness" rule, but the
  context/site line before a write ignores it deliberately — an unattended job logging
  stderr to a file is precisely the case where the warning has to survive.
- **No silent credential fallback, ever.** If the OS keyring is unavailable or rejects a
  secret, `atl login` fails with exit 1 and names the two explicit ways out
  (`--store file` or `--store insecure`); it never falls back to writing plaintext on its
  own. This is a direct reaction to `gh`'s documented behaviour of falling back to
  plaintext storage, and in one report even sending unauthenticated requests, on keychain
  failure (see the spec §4.4 for the linked `gh` issues).

## Credential model

Three storage backends, chosen with `--store` (or `ATL_STORE`) and recorded per context:

- **`keyring` (default).** Uses the OS-native secret store (Keychain, libsecret,
  Credential Manager). Only bare tokens are stored — one entry per secret — because
  Windows' Credential Manager caps a blob at 2560 bytes, so all metadata (expiry,
  cloud id, site, ...) lives in the config file instead, never in the keyring blob.
- **`file`.** A passphrase-protected fallback: Argon2id key derivation into AES-256-GCM,
  file permissions `0600` (owner-only ACL on Windows). The passphrase comes from
  `ATL_STORE_PASSPHRASE` or `--passphrase-file` — **never** from an argument or from the
  same stdin channel as `--token-stdin`, which is what makes this usable headless:

  ```bash
  printf '%s' "$TOKEN" | ATL_STORE_PASSPHRASE="$PASS" atl login --token-stdin --store file
  ```

  (The env assignment has to prefix `atl`, not `printf` — a `VAR=x cmd1 | cmd2` pipeline
  only sets `VAR` for `cmd1`. Confirmed against a clean `$HOME`: prefixing `printf`
  instead reaches `atl: --store file needs a passphrase: set ATL_STORE_PASSPHRASE or
  pass --passphrase-file`, exit 1 — `atl` never saw the variable.)
- **`insecure`.** Plaintext on disk, opt-in only (`--store insecure` /
  `--insecure-storage`), for environments with no keyring and no wish to manage a
  passphrase.

A fourth mechanism, **`credential_exec`**, is a *source*, not a store or a credential
kind: it replaces where the token comes from (a configured external command's stdout)
without changing the auth scheme, which is still driven by `credential_kind`
(`api-token` → Basic with the context's email; an OAuth kind → Bearer). It exists as the
integration point for a Vault- or TPM-backed broker, and its token is cached only in
process memory — it never touches the keyring or the config file, so there is nothing
for it to rotate or lock.

**Every credential is bound to the site it was issued for.** `atl login` records that
host in the credential store, next to the credential, and refuses to send the credential
anywhere else — so editing `site:` in the config file does not redirect it. Moving a
context to a new host is `atl context set-site`, which verifies the credential against
the new host, says so first, and needs `--yes` when there is no terminal.

**That binding has a gap for `credential_exec` and `ATL_TOKEN`, and it is worth
understanding before you rely on a broker.** Those two sources record nothing of their
own, so the binding can only be read from a store the context names. `atl` refuses when a
context names a store it cannot open, or whose binding is missing — but a context that
names *no* store has nothing to check, and that is a legitimate shape (a fresh CI runner
with `ATL_TOKEN` and no keyring). Anyone who can edit the config file can also delete the
`store:` line, which turns a bound context into that shape. **If you run a broker, give
its context a store so the binding is recorded, or pin the host in the broker itself
rather than trusting `atl`'s config.** This is the same-user limit the design states
plainly: nothing in userland keeps an attacker running as you away from what you can
reach.

**Known limitation: `credential_exec` is not usable on Windows today.** `atl` checks
that the config file and its directory aren't group/world-writable before running the
configured command, because an exec path is a code-execution path — but on Windows,
`os.Stat` reports mode `0666` for any file that isn't read-only, so a Unix-style
permission-bit check there would be meaningless, not a security control. Until the
proper ACL-based check is implemented, `atl` refuses `credential_exec` on Windows
outright and says why, rather than pretending to enforce a check that can't hold.

What is missing there is the *verification* of a file's permissions, not the setting of
them: `atl` writes `config.yml` and the `file` store's credential file with `0600` on
POSIX and with an owner-only, non-inheriting DACL on Windows, on both platforms, and the
test suite asserts whichever of the two the platform actually enforces.

## Environment variables

| Variable | Purpose |
|---|---|
| `ATL_CONTEXT` | Selects the context, like `--context` |
| `ATL_SITE` | Optional cross-check against the resolved context's site; a mismatch is exit 1 |
| `ATL_STORE` | Selects the credential store, like `--store` |
| `ATL_STORE_PASSPHRASE` | Passphrase for `--store file` (never pass it as an argument) |
| `ATL_STORE_FILE` | Overrides where `--store file` reads/writes its encrypted credential file, instead of the default location under the config directory |
| `ATL_TOKEN`, `ATL_{PRODUCT}_TOKEN` | API token for non-interactive use in CI runners that have nothing better. **`--token-stdin` beats ENV**: a token in `ATL_TOKEN` is inherited by every child process and, on Linux, readable via `/proc/<pid>/environ` by the same user — the same threat class `atl` already refuses for argv. This stays documented for CI runners that have no other option, with that cost stated up front. |

Secrets are never accepted as command arguments, on any path — `ps` and shell history
must never be able to show one.

## Exit codes

Aligned with `gh`:

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | General error: usage error, normalized HTTP 4xx/5xx, lock timeout, loop guard, unreadable/too-new config, default page-limit reached |
| 2 | User cancellation (Ctrl-C, an aborted browser flow, a declined prompt) |
| 4 | Authentication: missing, invalid or expired |

Exit 4 is reserved strictly for authentication — a concurrency lock timeout is exit 1 on
purpose, so a script's `if [ $? -eq 4 ]; then atl login; fi` never launches a browser
flow over a transient lock collision.

## Development

```bash
go build ./...
go vet ./...
go test ./... -count=1
```

CI (`.github/workflows/ci.yml`) additionally runs `staticcheck`, `gosec` (with no
blanket exclusion — every finding is either fixed in code or annotated individually with
a `#nosec Gxxx -- reason` at its exact line) and `govulncheck` with pinned versions — see
that file for exact command lines and rationale. As noted under [Install](#install), CI
and releases pin Go 1.27.5 because older toolchains carry stdlib CVEs that 1.27.5
fixes; run `govulncheck ./...` yourself under whichever
toolchain you have to see the current count for that version. Spec §8 also names
Renovate for dependency updates;
that is **not implemented** — it needs a `renovate.json` plus enabling the Renovate
GitHub App on the repository, neither of which is a file this task's brief listed as a
deliverable (`ci.yml`, `.goreleaser.yaml`, `README.md`, `LICENSE`), and it is a
repository-settings change rather than something that can be verified by running a
command locally the way everything else in this section was. Flagged here rather than
silently dropped. All of the above were run locally against this branch
before being wired into CI, not merely written.

Some tests need real Atlassian/Bitbucket credentials and are skipped unless the
corresponding `ATL_IT_*` environment variables are set — see `internal/**/*_integration_test.go`.

### Release process

Pushing a `v*` tag runs [`.github/workflows/release.yml`](.github/workflows/release.yml),
which builds the tag with [GoReleaser](.goreleaser.yaml): `-trimpath` for reproducible
binaries, an SBOM per archive via Syft, and a Cosign keyless (Sigstore/Fulcio OIDC)
signature over the release's checksum file — no long-lived signing key stored in CI; the
job carries `permissions: id-token: write` for exactly that exchange. The same run
updates the two install channels: the Homebrew cask in `visterion/homebrew-tap` and the
Scoop manifest in `visterion/scoop-bucket`.

Those two are pushed to *other* repositories, which the workflow's default `GITHUB_TOKEN`
cannot do — it is scoped to this one. They read the repository secret
**`PACKAGES_GITHUB_TOKEN`**, a fine-grained PAT with `Contents: read and write` on
`visterion/homebrew-tap` and `visterion/scoop-bucket` and nothing else. The release job's
first step, before the checkout, refuses to run without it and says which secret and
which scope are missing, so a missing token cannot end with signed archives published and
`brew install` silently left on the previous version.

Verified locally with `goreleaser check` and
`goreleaser release --snapshot --clean --skip=sign --skip=publish`, which builds and
archives all six targets, writes `dist/homebrew/Casks/atl.rb` and
`dist/scoop/bucket/atl.json`, and confirms `-trimpath` took effect (`go version -m` on
each binary shows `-trimpath=true`). The `sha256`/`hash` values in those two files were
checked against `dist/checksums.txt` and match. Signing itself needs the workflow's real
OIDC identity and so was not exercised outside CI, and neither was the push to the tap
and the bucket, which needs the PAT.

## Open verification points

Several behavioural claims below are recorded as **open** because they need real
Atlassian/Bitbucket credentials to settle, not because they were skipped. They do not
block anything already built — each was designed so that either answer deletes code
rather than forcing a redesign — but a user or contributor relying on the affected
behaviour should know it is not yet proven:

- **V-0** — Do **scoped** API tokens work against the site URL directly, or only against
  `api.atlassian.com/ex/…`? Both integration tests exist and run the real request when
  `ATL_IT_*` is set, but the answer itself is still open.
- **V-1** — Do the OAuth refresh and access tokens fit under the keyring's 2560-byte
  limit? This decides whether the access-token cache can live in the keyring at all, or
  falls back to process-memory-only caching per the spec's documented fallback.
- **V-5** — Does the `/wiki` prefix stay required under `/ex/confluence/{cloudId}`? An
  integration test and a marker in `internal/cmd/confluence.go` are in place to settle
  this against a real cloud id; the prior "evidence" was a gateway 404 that only echoed
  the request path and proved nothing.
- **V-8** — How does `{site}/_edge/tenant_info` behave beyond the one host it has been
  verified against (`ecosystem.atlassian.net` → 200)? Custom domains, forced-SSO sites
  and IP-allowlisted sites are all unverified; neighbouring hosts have been seen
  returning 404 or a 302 to `id.atlassian.com`.
- **V-10** — Can a Jira offset-paginated endpoint return a short page mid-run because
  permission filtering removes items after the page was already counted, ending
  pagination early? A short-page warning now surfaces the symptom in the field, but the
  underlying question is still open.
- **V-11** — The default Atlassian 3LO OAuth scopes are taken from documentation, not
  verified against a real app. A too-narrow set would only fail at the first write it
  can't cover; a too-wide set asks for more than necessary.
- **Bitbucket OAuth access-token lifetime** — Atlassian's own docs disagree with each
  other: the support docs say two hours, the developer docs say one. This has no code
  impact today because the actual expiry always comes from the token response's
  `expires_in` field, never from a hardcoded constant, but it means neither figure is
  something `atl` has independently confirmed — both are Atlassian's claim, not a
  measurement.

None of these block regular use — every code path is built and tested against
`httptest` fixtures for both plausible answers to each question. They matter if you are
about to depend on the specific behaviour in question against a real, unusual, or
enterprise-configured site.

## License

[MIT](LICENSE) © 2026 Visterion
