package cmd

import "github.com/spf13/pflag"

// The root command's help text lives here rather than in internal/cli so
// that it sits with the rest of atl's help and is covered by the same test
// that executes every example in the tree (examples_test.go). internal/cli
// cannot reach this package's test seams (fetchCloudID, openStore), so a
// root Long/Example defined there would be the one page nothing runs.
//
// The one thing this text must do, above being complete: say plainly that
// atl is modelled on gh, and say which parts of that model hold and which
// deliberately do not. An agent reading this has gh in its training data;
// naming the lineage lets it transfer what it knows, and naming the
// divergences stops it transferring what it must not.

// RootShort is the one-line description of `atl`.
const RootShort = "atl is a unified CLI for Jira, Confluence and Bitbucket Cloud, modelled on gh"

// RootLong is the root command's help page.
const RootLong = `atl is a unified command-line tool for Jira, Confluence and Bitbucket Cloud.
It is modelled on GitHub's gh, closely and on purpose, so that what you
already know about gh transfers instead of having to be guessed.

WHAT TRANSFERS FROM gh

  Command shape. Commands read <product> <resource> <verb>, the way gh reads
  <resource> <verb>: atl jira issue list, atl confluence page view,
  atl bitbucket pr list.

  The escape hatch. atl api <product> <path> is gh api <path>, with the
  product named first and Atlassian's own full REST path second. Everything
  the convenience commands do not cover is reachable through it.

  Field typing. -F/--field is the TYPED parameter and -f/--raw-field the
  STRING one. That is gh's assignment, not the intuitive one:
  -F maxResults=50 sends the JSON number 50, -f maxResults=50 sends "50".
  key[]=value collects a JSON array and key[sub]=value builds a nested
  object. Adding any parameter switches the request to POST unless -X says
  otherwise.

  Flags. --paginate, --slurp, --jq, --template, -i/--include, -H/--header,
  -X/--method and --input mean what they mean in gh.

  Exit codes. See EXIT CODES below; they are gh's, so ` + "`if atl auth status`" + `
  and a check for exit 4 behave the way a gh-shaped script expects.

WHERE atl DIVERGES FROM gh

  A confident wrong transfer costs more than no transfer, so every deliberate
  difference is listed here rather than left to be discovered:

  * There is no ` + "`atl auth token`" + `, and there never will be. gh auth token
    prints a live credential to stdout; atl has no command that hands the
    secret over, which is the point of its credential handling.
  * atl api has no --hostname. The site always comes from the resolved
    context, never from a per-call flag.
  * Nothing in a path is expanded. gh substitutes {owner} and {repo} from the
    current repository; atl sends {workspace} to Atlassian verbatim, so
    substitute placeholders yourself.
  * --paginate merges the ITEMS of every page into one JSON array. gh emits
    the page documents instead, but every Atlassian response is an envelope
    around an items field, so concatenating envelopes would be useless.
    --paginate --slurp returns the page objects when you need their metadata.
  * A field value is never read from a file: -F key=@file sends the literal
    text "@file", where gh would read the file. --input takes a whole request
    body from a file, or from - for stdin.
  * Switching account is ` + "`atl context use NAME`" + `. There is no
    ` + "`atl auth switch`" + `: the equivalent of a gh account is an atl context.
  * atl login never falls back to plaintext credential storage. If the OS
    keyring is unusable it exits 1 and names the two deliberate ways out,
    --store file and --store insecure.

OUTPUT

  Format follows stdout, decoration follows stderr. At a terminal the
  convenience commands print a table through a pager; in a pipe they print
  JSON. atl api always prints JSON — indented at a terminal, compact in a
  pipe. --json forces JSON at a terminal and switches the pager off, --jq
  applies a jq expression and --template a Go template. Warnings, and the
  "→ context ... · site ..." line printed before every writing request, go to
  stderr, so stdout stays machine-readable in every mode. That one line is
  printed whether or not stderr is a terminal — an unattended job logging to
  a file is exactly where a write to the wrong tenant costs most.

EXIT CODES

  0  success
  1  general error: a usage error, an HTTP 4xx/5xx after normalisation, a
     lock timeout, an unreadable or too-new config file, or the default page
     limit reached while pages were still pending
  2  cancelled by the user: Ctrl-C, an aborted browser flow, a declined
     prompt
  4  authentication, and only authentication: the credential is missing,
     invalid or expired

  Exit 4 is reserved for authentication so that this idiom is safe — a lock
  collision or an HTTP error can never trigger a login:

    atl jira issue list
    if [ $? -eq 4 ]; then atl login; fi

ENVIRONMENT

  ATL_CONTEXT           selects the context, like --context
  ATL_SITE              cross-check only; a mismatch with the resolved
                        context's site is exit 1, never a redirect
  ATL_STORE             selects the credential store, like --store
  ATL_STORE_PASSPHRASE  passphrase for --store file
  ATL_STORE_FILE        overrides where the file/insecure store is kept
  ATL_TOKEN,
  ATL_<PRODUCT>_TOKEN   API token for CI runners that have nothing better;
                        --token-stdin is preferred, because an environment
                        variable is inherited by every child process
  NO_COLOR              disables colour
  PAGER                 the pager used at a terminal (default: less)

  A secret is never accepted as a command-line argument, on any path.`

// RootExample is the root command's example block. Every line of it is
// executed by TestEveryExampleRuns.
const RootExample = `  # The escape hatch: any Atlassian REST path, authenticated
  atl api jira /rest/api/3/myself

  # The convenience commands cover the everyday reads
  atl jira issue list
  atl confluence page view 123456
  atl bitbucket pr list my-repo

  # Machine-readable output anywhere, and a jq filter over merged pages
  atl jira issue list --json
  atl api confluence /wiki/api/v2/pages --paginate --jq '.[].title'

  # Which context is current, and what it can authenticate as
  atl context list
  atl auth status`

// Global flag help. These two are registered on the root command, so they
// apply to every subcommand; the credential-store flags next to them come
// from RegisterStoreFlags (store.go).
const (
	contextFlagUsage = "context to send this command to; precedence is --context > ATL_CONTEXT > the current context (atl context use)"
	jsonFlagUsage    = "print JSON even at a terminal, instead of a table, and switch the pager off; output in a pipe is JSON either way"
)

// RegisterGlobalFlags registers every flag that applies to the whole tree on
// the root command's persistent flag set. It exists so that the help text of
// the global flags lives with the rest of the help — and so the test that
// checks every flag's usage string sees the same strings the binary prints.
func RegisterGlobalFlags(fs *pflag.FlagSet) {
	fs.String("context", "", contextFlagUsage)
	fs.Bool("json", false, jsonFlagUsage)
	RegisterStoreFlags(fs)
}
