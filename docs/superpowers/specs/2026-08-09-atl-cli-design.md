# `atl` — Unified CLI für Atlassian Cloud (Jira, Confluence, Bitbucket)

**Datum:** 2026-08-09
**Status:** Design / Spec, bereit für Implementierungsplanung
**Sprache:** Code und Kommentare Englisch; dieses Dokument Deutsch

---

## 1. Zielsetzung

Ein einzelnes Go-Binary `atl`, das Jira Cloud, Confluence Cloud und Bitbucket Cloud
bedient. Bedienung so nah wie möglich an `gh` (GitHub CLI), damit sowohl Menschen als
auch LLM-Agents den Flow ohne Lernkurve beherrschen. Kontextmodell von `oc`/`kubectl`.
Lauffähig und gehärtet auf Windows und Linux.

### Nicht-Ziele (v1)

- Keine Abdeckung von Jira Service Management, Bitbucket Pipelines-Verwaltung,
  Confluence-Admin, Atlassian-Admin-APIs über die generische Schicht hinaus.
- Kein Codegen aus OpenAPI-Specs.
- Kein Plugin-/Extension-System.
- Kein Credential-Broker-Daemon (die Architektur hält den Platz dafür frei, siehe §4.6).
- Kein macOS-Support als Release-Ziel (Code bleibt portabel, wird aber nicht getestet).

### Getroffene Grundsatzentscheidungen

| Entscheidung | Wahl |
|---|---|
| Primärer Nutzer | Beides, interaktiv zuerst (TTY-Ausgabe hübsch, `--json` für Maschinen) |
| Auth-Verfahren | API-Token **und** OAuth 2.0 (3LO) gleichwertig ab v1 |
| Funktionsumfang | Breit + generisch: exzellenter `atl api`-Layer, wenige Convenience-Commands |
| Sicherheitsfokus | Credential-Schutz, Transport-Härtung, Supply-Chain, sichere Defaults |
| Kontexte | Mehrere Sites/Accounts, benannte Kontexte |
| CLI-Form | Ein Binary `atl`, Produkt-Namespace (`atl jira …`, `atl api jira …`) |
| Agent-Isolation | Hygiene-Stufe (kein Broker), plus `credential-exec`-Escape-Hatch |
| Architektur | Ansatz A: Transport-Kern, dünne Commands |

---

## 2. Belegte Fakten über die Atlassian-APIs

**Alle Aussagen unten sind an Primärquellen oder Live-Aufrufen belegt.** Sie sind die
Grundlage des Designs; wer sie ändert, ändert das Design.

### 2.1 Authentifizierung

| Fakt | Beleg |
|---|---|
| Bitbucket **App Passwords** wurden am **28.07.2026 permanent entfernt** (Brownouts ab 09.06.2026). Empfehlung: „All integrations using app passwords should start using API tokens with scopes immediately." | <https://support.atlassian.com/bitbucket-cloud/docs/using-app-passwords/> |
| Bitbucket-API mit Atlassian-API-Token: Basic Auth mit **Atlassian-Account-E-Mail** (nicht Bitbucket-Username) + Token, gegen `api.bitbucket.org/2.0`. Token **muss** Scopes tragen (z. B. `read:repository:bitbucket`). | <https://support.atlassian.com/bitbucket-cloud/docs/using-api-tokens/> |
| Jira/Confluence Basic Auth: `base64(email:api_token)` im `Authorization: Basic`-Header. Passwort-Auth ist deprecated. | <https://developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis/> |
| Atlassian-API-Tokens: Ablauf frei wählbar **1–365 Tage**, Default 1 Jahr. **Scoped** Tokens funktionieren nur gegen `api.atlassian.com/ex/…`, nicht gegen die Site-URL. | <https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/> |
| OAuth 2.0 (3LO): `client_secret` beim Token-Exchange **zwingend**; **kein PKCE**, **kein Device Flow**. Token-Endpoint `https://auth.atlassian.com/oauth/token`. | <https://developer.atlassian.com/cloud/oauth/getting-started/implementing-oauth-3lo/> |
| Atlassian offiziell zu PKCE: „No. Currently, Atlassian only supports the authorization code flow." (21.05.2024) | <https://community.developer.atlassian.com/t/oauth-2-0-with-proof-key-for-code-exchange-pkce/80173> |
| Rotating Refresh Tokens: jede Nutzung gibt ein neues Refresh-Token aus und **setzt das 90-Tage-Inaktivitätsfenster zurück**; altes Token wird deaktiviert; Reuse-Leeway 10 Minuten; Scope `offline_access` nötig. Ein **absolutes** Maximum ist **nicht dokumentiert** (Community berichtet von faktisch ~1 Jahr). | <https://developer.atlassian.com/cloud/jira/platform/oauth-2-3lo-apps/>, <https://community.developer.atlassian.com/t/expiry-of-refresh-token-jira-cloud-oauth2-3lo-grants/28294> |
| Sites/cloudId über `https://api.atlassian.com/oauth/token/accessible-resources`. | <https://developer.atlassian.com/cloud/oauth/getting-started/implementing-oauth-3lo/> |
| **Es gibt keine öffentliche API zum Ausstellen von API-Tokens.** Erneuerung ist immer ein manueller Browser-Schritt auf `id.atlassian.com/manage/api-tokens`. | ergibt sich aus obiger Doku (kein Endpoint dokumentiert) |

### 2.2 Base-URLs — abhängig von der Credential-Art

Dies ist die zentrale Falle des Projekts: **die richtige Base-URL folgt aus dem
Credential-Typ, nicht aus dem Produkt.**

| Credential | Jira | Confluence | Bitbucket |
|---|---|---|---|
| Klassischer API-Token (Basic) | `https://{site}.atlassian.net/rest/api/3` | `https://{site}.atlassian.net/wiki/api/v2` | nicht anwendbar |
| Scoped API-Token | `https://api.atlassian.com/ex/jira/{cloudId}` | `https://api.atlassian.com/ex/confluence/{cloudId}` | `https://api.bitbucket.org/2.0` (Basic: E-Mail + Token) |
| OAuth 3LO (Bearer) | `https://api.atlassian.com/ex/jira/{cloudId}` | `https://api.atlassian.com/ex/confluence/{cloudId}` | `https://api.bitbucket.org/2.0` |

### 2.3 Pagination — drei unterschiedliche Schemata

| API | Mechanik | Belegter Fallstrick |
|---|---|---|
| **Jira** | Cursor über `nextPageToken`. `GET/POST /rest/api/3/search` ist **entfernt** und liefert `410 Gone`; nur `/rest/api/3/search/jql`. Kein `total` mehr; Zählung über `POST /rest/api/3/search/approximate-count`. | `nextPageToken` kann sich wiederholen → **Endlosschleife**: <https://community.atlassian.com/forums/Jira-questions/JIRA-Search-pagination-with-nextPageToken-doesn-t-updated-on-2nd/qaq-p/3101873> |
| **Confluence v2** | Cursor im **`Link`-Header** mit `rel="next"`; nicht im Body. | Wer nur den Body parst, paginiert nie. <https://developer.atlassian.com/cloud/confluence/rest/v2/intro/> |
| **Bitbucket** | Body-Felder `values`, `next` (absolute URL), `page`, `pagelen`, `size`. | `next` ist eine vollständige URL → Host muss gegen die Allowlist geprüft werden. |

**Verifikationskommando Bitbucket (live geprüft am 2026-08-09):**

```bash
curl -s 'https://api.bitbucket.org/2.0/repositories/atlassian?pagelen=2' \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(sorted(d.keys()))'
# → ['next', 'page', 'pagelen', 'size', 'values']
```

### 2.4 Fehlerformate

| API | Form | Beleg |
|---|---|---|
| Jira | `{"errorMessages": [...], "errors": {...}}` | Jira REST-Doku |
| Confluence v2 | `{"errors": [{"status","code","title","detail"}]}` | Confluence v2-Doku |
| Bitbucket | `{"type":"error","error":{"message","detail","data"}}` | live geprüft am 2026-08-09 via `curl -s 'https://api.bitbucket.org/2.0/repositories?pagelen=2'` (liefert CHANGE-2770-Deprecation in genau dieser Hülle) |

### 2.5 Plattform-Constraint Windows

Der Windows Credential Manager begrenzt einen Credential-Blob auf **2560 Bytes**
(`CRED_MAX_CREDENTIAL_BLOB_SIZE` = 5 × 512). Atlassian-Access-Tokens sind JWT-artig und
können in diese Größenordnung kommen.

**Konsequenz fürs Design:** Im Keyring liegt **nur das Refresh-Token** plus Metadaten.
Das Access-Token lebt ausschließlich im Prozessspeicher und wird bei Bedarf neu geholt.

> **Offener Verifikationspunkt (V-1):** Die tatsächliche Byte-Größe eines Atlassian-
> Refresh- und Access-Tokens ist beim ersten echten Login zu messen und hier
> nachzutragen. Falls schon das Refresh-Token die 2560 Bytes reißt, greift der
> Fallback-Store (§4.4) auch bei vorhandenem Keyring — dann mit lauter Meldung, nicht
> still.

---

## 3. Verhalten aus Nutzersicht

### 3.1 Command-Oberfläche

```
atl auth   login | logout | status | switch | refresh     # KEIN `atl auth token`
atl api    jira | confluence | bitbucket  <path>          # Herzstück
atl config get | set | list
atl context list | use | show
atl completion  bash | zsh | fish | powershell
atl version

atl jira       issue list | issue view
atl confluence page list  | page view
atl bitbucket  repo list  | pr list | pr view
```

`atl login`, `atl logout`, `atl whoami` existieren als Top-Level-Aliase auf die
`atl auth …`-Varianten (oc-Gewohnheit), ohne die gh-Struktur aufzugeben.

### 3.2 `atl api` — Flags identisch zu `gh api`

`-X/--method`, `-f/--field` (typisiert), `-F/--raw-field`, `-H/--header`,
`--paginate`, `--jq`, `--template`, `-i/--include`, `--input -` (stdin),
`--hostname`/`--context`.

Beispiele:

```bash
atl api jira /rest/api/3/myself
atl api jira -X POST /rest/api/3/search/jql -f jql='project = ABC' -f maxResults=50
atl api confluence /wiki/api/v2/spaces --paginate --jq '.[].key'
atl api bitbucket /2.0/repositories/{workspace} --paginate
```

### 3.3 Ausgabeverhalten

- **TTY:** Tabelle, Farben (respektiert `NO_COLOR`), Pager bei langen Ausgaben.
- **Pipe/kein TTY:** JSON, keine Farben, keine Fortschrittsanzeigen.
- `--json` erzwingt JSON auch am TTY; `--jq`/`--template` transformieren.
- **Warnungen und Diagnostik gehen immer auf stderr**, damit stdout maschinenlesbar bleibt.

### 3.4 Exit-Codes (gh-kompatibel)

| Code | Bedeutung |
|---|---|
| 0 | Erfolg |
| 1 | Allgemeiner Fehler (inkl. HTTP 4xx/5xx nach Normalisierung) |
| 2 | Usage-Fehler (falsche Flags/Argumente) |
| 4 | Authentifizierung: fehlend, ungültig oder abgelaufen |

Exit 4 ist bewusst getrennt, damit CI und Agents „neu einloggen nötig" von echten
Fehlern unterscheiden können, statt in Retry-Schleifen zu laufen.

### 3.5 Login-Erlebnis und Ablauf-Handling

- Interaktiv wird **OAuth bevorzugt** (wenigstes Wiederanmelden durch Auto-Refresh);
  API-Token ist der Weg für headless/CI.
- OAuth ist **Bring-Your-Own-App**: einmalig Client-ID und Secret aus der Atlassian
  Developer Console, danach Browser-Flow mit Loopback-Redirect. Grund: ohne PKCE und
  Device Flow (§2.1) dürfte ein öffentlich verteiltes Binary kein Client-Secret
  mitliefern.
- Der Kontext speichert das bekannte Ablaufdatum. Ab **14 Tagen** vor Ablauf schreibt
  jeder Aufruf eine einzeilige Warnung auf stderr.
- `atl login --renew` übernimmt Site, E-Mail, Client-ID und Scopes aus dem bestehenden
  Kontext; es bleibt nur der Browser-Klick bzw. das Einfügen des neuen Tokens.
- Ein 401/403 mit abgelaufenem Credential erzeugt **keine** rohe Atlassian-Meldung,
  sondern den nächsten Schritt inklusive URL, plus Exit 4.

**Realistische Erwartung:** Mindestens **einmal jährlich** ist eine manuelle
Neuanmeldung nötig (API-Token: hartes 365-Tage-Limit; OAuth: dokumentiert nur das
rollierende 90-Tage-Fenster, faktisch aber möglicherweise ein Jahreslimit). Das Design
kann das nicht wegnehmen, nur schmerzfrei machen.

---

## 4. Architektur

### 4.1 Modulschnitt

```
cmd/atl/                    main, Signal-Handling, Exit-Code-Rückgabe
internal/cli/               root-Command, globale Flags, Fehler→Exit-Code-Mapping
internal/config/            Kontexte, Kaskade Flag > ENV > Datei
internal/auth/              Authenticator-Interface + Impls (APIToken, OAuth3LO, Exec)
internal/auth/store/        Keyring-Backends (wincred, secret-service) + Fallback
internal/transport/         gehärteter http.Client, Redirect-Policy, Retry,
                            Rate-Limit, Redaction
internal/product/           je Produkt: Base-URL-Resolver + Pagination-Adapter
internal/api/               generischer Request-Layer — Basis von `atl api`
internal/render/            Tabelle / JSON / --jq / --template, TTY-Erkennung
internal/cmd/               die eigentlichen Commands (dünn)
```

**Invariante:** Es gibt genau **einen** Pfad ins Netz — `internal/transport`. Jede
Härtung existiert dadurch nur einmal. Convenience-Commands rufen `internal/api` auf und
implementieren nichts parallel: `atl jira issue list` baut denselben Request wie
`atl api jira -X POST /rest/api/3/search/jql`.

### 4.2 Kontext-Modell

Eine Config-Datei (`%APPDATA%\atl\config.yml` bzw. `~/.config/atl/config.yml`) mit
mehreren benannten Kontexten. Ein Kontext enthält: Name, Site-URL, Credential-Typ,
optional cloudId (gecacht), optional Ablaufdatum, optional `credential-exec`. **Niemals
das Secret selbst.**

Auflösungsreihenfolge: `--context` Flag > `ATL_CONTEXT` > `current-context` in der Datei.
Für Credentials zusätzlich: `ATL_TOKEN` (bzw. `ATL_JIRA_TOKEN` etc.) schlägt alles und
wird **nie** persistiert.

### 4.3 Auth-Abstraktion

```go
type Authenticator interface {
    Apply(*http.Request) error  // setzt Authorization-Header
    Kind() string               // "api-token" | "oauth" | "exec"
}
```

Drei Implementierungen:

1. **APIToken** — Basic Auth, `email:token`. Erkennt klassisch vs. scoped über einen
   Probe-Request und speichert das Ergebnis im Kontext, damit die Base-URL-Auflösung
   (§2.2) deterministisch wird.
2. **OAuth3LO** — Bearer; hält das Refresh-Token im Store, tauscht Access-Tokens im
   Speicher, implementiert Rotation samt 10-Minuten-Leeway und schreibt das neue
   Refresh-Token atomar zurück.
3. **Exec** — `kubectl`-Vorbild: führt ein konfiguriertes Kommando aus und liest den
   Token von dessen stdout. Damit sind Vault, TPM oder ein späterer Broker anschließbar,
   ohne dass `atl` sie kennen muss.

### 4.4 Credential-Speicherung

- **Default:** OS-Keyring (Windows Credential Manager, Linux Secret Service/libsecret).
- **Kein stiller Fallback.** Fehlt der Keyring, bricht `atl login` mit klarer Meldung ab
  und nennt genau zwei Auswege: `ATL_TOKEN` per ENV oder `--insecure-storage`.
  *Begründung:* `gh` fällt still auf Plaintext zurück und schickt in einem Fall bei
  Keychain-Fehlern sogar unauthentifizierte Requests
  (<https://github.com/cli/cli/issues/10108>, <https://github.com/cli/cli/issues/8954>,
  <https://github.com/cli/cli/issues/13317>). Dieses Verhalten erben wir nicht.
- **Fallback-Datei** nur mit Passphrase-Ableitung (Argon2id → AES-256-GCM). Ohne
  Passphrase wäre es Obfuskation, nicht Verschlüsselung. Dateirechte `0600` (Linux) bzw.
  Owner-only-ACL (Windows).

### 4.5 Transport-Härtung

- TLS-Minimum 1.2; kein Schalter, der die Zertifikatsprüfung abschaltet.
- **Host-Allowlist:** `*.atlassian.net`, `api.atlassian.com`, `auth.atlassian.com`,
  `api.bitbucket.org`. Gilt auch für gefolgte `next`-URLs (§2.3) und Redirects.
- **Redirect-Policy:** Authorization-Header wird beim Host-Wechsel verworfen.
- Timeouts (Connect/Response/Gesamt), begrenztes Retry mit exponentiellem Backoff für
  429/5xx, `Retry-After` wird respektiert.
- **Redaction** im Transport-Layer: Tokens werden in jeder Ausgabe inklusive
  Fehlermeldungen und Panics maskiert.
- Secrets werden **nie** als Argv übergeben (Shell-History) — nur ENV oder stdin.

### 4.6 Bewusst offen gelassen

Der schmale `Authenticator` (§4.3) plus `Exec`-Implementierung ist die Sollbruchstelle
für einen späteren Credential-Broker im ssh-agent-Stil. Er ist **nicht Teil von v1**,
aber sein Einbau wäre eine zusätzliche Implementierung, kein Umbau.

### 4.7 Agent-Hygiene (explizite Anforderung)

- **`atl auth token` existiert nicht** — bewusste Abweichung von `gh`.
- Kein Debug-/Verbose-Flag zeigt jemals den `Authorization`-Header.
- Empfohlenes Muster: ein **eigener Kontext für Agents** mit eng gescoptem, kurzlebigem
  Token; der persönliche Kontext bleibt davon getrennt.
- **Ehrliche Grenze, die dokumentiert wird:** Läuft ein Agent als derselbe OS-User, kann
  keine Userland-Maßnahme ihn dauerhaft vom Keyring aussperren. `atl` verhindert das
  versehentliche Leaken und die Weiterverwendung, nicht den gezielten Zugriff eines
  gleichberechtigten Prozesses. Wer mehr braucht, nimmt `credential-exec` mit einem
  Broker unter eigenem OS-User.

---

## 5. Pagination-Adapter

Ein Interface pro Produkt, ein gemeinsames `--paginate`:

```go
type Paginator interface {
    Next(resp *http.Response, body []byte) (nextURL string, items []json.RawMessage, err error)
}
```

- **Jira:** liest `nextPageToken`, baut die Folgeanfrage.
- **Confluence:** parst den `Link`-Header auf `rel="next"`.
- **Bitbucket:** nimmt `next` aus dem Body, prüft den Host gegen die Allowlist.

**Zwei Schutzmaßnahmen, direkt aus den Belegen in §2.3:**

1. **Loop-Guard** — Abbruch mit Fehler, wenn ein Cursor sich wiederholt oder eine Seite
   leer zurückkommt (gegen den dokumentierten Jira-Bug).
2. **Seitenlimit** (Default 100, per Flag änderbar) mit klarer Fehlermeldung statt
   stiller Endlosschleife.

Ausgabe von `--paginate` ist ein zusammengeführtes JSON-Array, streamend geschrieben.

---

## 6. Fehlernormalisierung

Ein Normalisierer übersetzt die drei Formate aus §2.4 in:

```go
type APIError struct {
    Status   int
    Product  string
    Messages []string
    Fields   map[string]string  // Jira-Feldfehler
    Raw      json.RawMessage
}
```

Daraus speisen sich Rendering (menschlich am TTY, JSON in der Pipe) und das
Exit-Code-Mapping aus §3.4. `410 Gone` auf einem Jira-Suchpfad erzeugt zusätzlich einen
gezielten Hinweis auf `/rest/api/3/search/jql` (§2.3).

---

## 7. Testing

| Schicht | Inhalt |
|---|---|
| Unit | Gegen `httptest`-Server mit Golden Files. Kein Netzwerk, deterministisch. Deckt alle drei Pagination-Schemata, alle drei Fehlerformate und die Base-URL-Matrix aus §2.2 ab. |
| CLI-Level | `testscript` (rogpeppe/go-internal): echte Binary-Aufrufe, Prüfung von stdout, stderr und Exit-Code. |
| Redaction | Eigener Test, der die vollständige Ausgabe eines Fehlerfalls (inkl. stderr und Panic-Pfad) gegen ein bekanntes Token-Muster prüft. |
| Integration | `-tags integration` gegen eine echte Site, nur manuell. Hier wird auch V-1 (§2.5) gemessen. |

Verpflichtend abgedeckte Fälle: Keyring nicht verfügbar → Exit ≠ 0 mit Anleitung
(nicht stiller Fallback); abgelaufenes Credential → Exit 4; Jira-Cursor-Wiederholung →
Loop-Guard greift; `next`-URL auf fremdem Host → Abbruch.

---

## 8. Plattform und Release

- **Ziele:** `windows/amd64`, `windows/arm64`, `linux/amd64`, `linux/arm64`.
- **Abhängigkeiten bewusst minimal:** `cobra`, `gojq` (pure-Go `--jq`, kein externes
  Binary), ein Keyring-Paket, `x/term`, `x/sys`.
- Pfade über `os.UserConfigDir()`; VT-Processing für Farben unter Windows; `NO_COLOR`
  wird respektiert.
- **Release** via GoReleaser: `-trimpath` für reproduzierbare Builds, SBOM via Syft,
  Signaturen via Cosign/Sigstore.
- **CI:** `govulncheck`, `gosec`, `staticcheck`, `go test ./...`, Renovate für Updates.

---

## 9. Offene Verifikationspunkte

| ID | Punkt | Wann |
|---|---|---|
| V-1 | Byte-Größe von Atlassian Refresh-/Access-Token gegen das 2560-Byte-Limit des Windows Credential Manager (§2.5) | Beim ersten echten OAuth-Login, vor Abschluss der Store-Implementierung |
| V-2 | Ob ein **absolutes** Maximum für Refresh-Tokens existiert (Doku sagt nein, Community sagt ~1 Jahr, §2.1) | Beobachtung im Betrieb; Design ist für beide Fälle korrekt |
| V-3 | Genaues Scope-Set, das Bitbucket-Token für `repo list` und `pr list` brauchen (§2.1) | Bei Implementierung der Bitbucket-Commands, gegen echte API |

Diese Punkte blockieren die Planung nicht — das Design ist für beide möglichen Ausgänge
jeweils korrekt. Sie sind vor dem Abschluss der betroffenen Task zu klären, nicht danach.
