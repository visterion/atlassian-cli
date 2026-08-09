# atl

`atl` is a unified command-line tool for Jira, Confluence and Bitbucket Cloud,
modelled on GitHub's `gh`.

## Status

Early scaffold. The project currently provides:

- The Go module (`github.com/ufelmann/atlassian-cli`).
- `internal/exitcode`: the process exit codes atl promises (`0` success,
  `1` general/usage error, `2` user cancellation, `4` authentication).
- `internal/transport`: the hardened HTTP transport every network call in
  atl goes through — a host allowlist, a redirect policy that drops the
  `Authorization` header on host change and refuses to follow redirects for
  unauthenticated requests, secret redaction on every output path, and
  `Retry-After` parsing.

The `atl` command itself is a placeholder; the cobra-based command tree is
introduced in a later task.

## Development

```bash
go build ./...
go vet ./...
go test ./...
```
