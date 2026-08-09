# `atl` — Unified CLI für Atlassian Cloud (Jira, Confluence, Bitbucket)

**Datum:** 2026-08-09
**Status:** Design / Spec, Runde 2 (nach adversarischem Review)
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
- Kein Credential-Broker-Daemon (die Architektur hält den Platz dafür frei, §4.8).
- Kein macOS-Support als Release-Ziel (Code bleibt portabel, wird aber nicht getestet).

### Getroffene Grundsatzentscheidungen

| Entscheidung | Wahl |
|---|---|
| Primärer Nutzer | Beides, interaktiv zuerst (TTY-Ausgabe hübsch, `--json` für Maschinen) |
| Auth-Verfahren | API-Token **und** OAuth gleichwertig ab v1 — für Bitbucket ein **eigener** OAuth-Provider (§2.1) |
| Funktionsumfang | Breit + generisch: exzellenter `atl api`-Layer, wenige Convenience-Commands |
| Sicherheitsfokus | Credential-Schutz, Transport-Härtung, Supply-Chain, sichere Defaults |
| Kontexte | Mehrere Sites/Accounts, benannte Kontexte |
| CLI-Form | Ein Binary `atl`, Produkt-Namespace (`atl jira …`, `atl api jira …`) |
| Agent-Isolation | Hygiene-Stufe (kein Broker), plus `credential-exec`-Escape-Hatch |
| Architektur | Ansatz A: Transport-Kern, dünne Commands |

---

## 2. Belegte Fakten über die Atlassian-APIs

**Alle Aussagen unten sind an Primärquellen oder Live-Aufrufen belegt** — außer den
ausdrücklich als *unbestätigt* markierten. Sie sind die Grundlage des Designs; wer sie
ändert, ändert das Design.

### 2.1 Authentifizierung — zwei getrennte OAuth-Welten

**Das ist die wichtigste Korrektur aus Review-Runde 1:** Atlassian 3LO und Bitbucket
OAuth sind **verschiedene Systeme**. Ein 3LO-Token aus der Developer Console
authentifiziert nicht gegen die Bitbucket-API.

| Fakt | Beleg |
|---|---|
| Bitbucket **App Passwords** wurden am **28.07.2026 permanent entfernt** (Brownouts ab 09.06.2026). Empfehlung: „All integrations using app passwords should start using API tokens with scopes immediately." | <https://support.atlassian.com/bitbucket-cloud/docs/using-app-passwords/> |
| Bitbucket-API mit Atlassian-API-Token: Basic Auth mit **Atlassian-Account-E-Mail** (nicht Bitbucket-Username) + Token, gegen `api.bitbucket.org/2.0`. Token **muss** Scopes tragen (z. B. `read:repository:bitbucket`). | <https://support.atlassian.com/bitbucket-cloud/docs/using-api-tokens/> |
| **Bitbucket OAuth ist eigenständig:** Consumer werden in den **Workspace-Einstellungen von Bitbucket** angelegt, nicht in der Atlassian Developer Console. Endpoints: `https://bitbucket.org/site/oauth2/authorize` und `https://bitbucket.org/site/oauth2/access_token`. **Access-Tokens laufen nach 2 Stunden ab**, Refresh-Tokens werden mitgeliefert. | <https://support.atlassian.com/bitbucket-cloud/docs/use-oauth-on-bitbucket-cloud/>; live geprüft 2026-08-09: `curl -X POST https://bitbucket.org/site/oauth2/access_token -d grant_type=client_credentials` → HTTP 400 `unauthorized_client` (eigener, existierender Endpoint) |
| Jira/Confluence Basic Auth: `base64(email:api_token)` im `Authorization: Basic`-Header. Passwort-Auth ist deprecated. | <https://developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis/> |
| Atlassian-API-Tokens: Ablauf frei wählbar **1–365 Tage**, Default 1 Jahr. | <https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/> |
| **UNBESTÄTIGT (V-0, blockierend):** ob **scoped** API-Tokens ausschließlich gegen `api.atlassian.com/ex/…` funktionieren und gegen die Site-URL scheitern. Zwei Abrufe derselben Seite lieferten widersprüchliche Lesarten; die Seite zeigt curl-Beispiele mit **beiden** Hosts. Siehe §9. | Quelle stützt die Aussage **nicht** eindeutig |
| Atlassian 3LO: `client_secret` beim Token-Exchange **zwingend**; **kein PKCE**, **kein Device Flow**. Token-Endpoint `https://auth.atlassian.com/oauth/token`. | <https://developer.atlassian.com/cloud/oauth/getting-started/implementing-oauth-3lo/> |
| Atlassian offiziell zu PKCE: „No. Currently, Atlassian only supports the authorization code flow." (21.05.2024) | <https://community.developer.atlassian.com/t/oauth-2-0-with-proof-key-for-code-exchange-pkce/80173> |
| 3LO Rotating Refresh Tokens: jede Nutzung gibt ein neues Refresh-Token aus und **setzt das 90-Tage-Inaktivitätsfenster zurück**; altes Token wird deaktiviert; Reuse-Leeway 10 Minuten; Scope `offline_access` nötig. Ein **absolutes** Maximum ist **nicht dokumentiert**. | <https://developer.atlassian.com/cloud/jira/platform/oauth-2-3lo-apps/> |
| Sites/cloudId über `https://api.atlassian.com/oauth/token/accessible-resources`. Liefert **Jira/Confluence-Container, keine Bitbucket-Workspaces.** | <https://developer.atlassian.com/cloud/oauth/getting-started/implementing-oauth-3lo/> |
| **Es gibt keine öffentliche API zum Ausstellen oder Abfragen von API-Tokens.** Erneuerung ist immer ein manueller Browser-Schritt auf `id.atlassian.com/manage/api-tokens`. | kein solcher Endpoint dokumentiert |

**Empfohlener Default für Bitbucket in v1:** scoped API-Token (dokumentiert, ein
Registrierungsschritt weniger). Bitbucket-OAuth ist ein vollwertiger, aber optionaler
zweiter Provider.

### 2.2 Base-URLs — Origin-Präfix, nie inklusive API-Pfad

**Konvention, die das ganze Design trägt:** Eine Base-URL ist **immer nur der
Origin-Teil**. Der vollständige API-Pfad kommt vom Aufrufer bzw. Command. Damit gilt
ausnahmslos `finalURL = base + path`, ohne Sonderfälle.

| Credential | Jira | Confluence | Bitbucket |
|---|---|---|---|
| Klassischer API-Token (Basic) | `https://{site}.atlassian.net` | `https://{site}.atlassian.net` | nicht anwendbar |
| Scoped API-Token | `https://api.atlassian.com/ex/jira/{cloudId}` | `https://api.atlassian.com/ex/confluence/{cloudId}` | `https://api.bitbucket.org` (Basic: E-Mail + Token) |
| Atlassian 3LO (Bearer) | `https://api.atlassian.com/ex/jira/{cloudId}` | `https://api.atlassian.com/ex/confluence/{cloudId}` | **nicht unterstützt** |
| Bitbucket-OAuth (Bearer) | nicht anwendbar | nicht anwendbar | `https://api.bitbucket.org` |

Die Pfade lauten entsprechend immer vollständig: `/rest/api/3/…` (Jira),
`/wiki/api/v2/…` (Confluence), `/2.0/…` (Bitbucket).

**Live geprüft 2026-08-09**, dass das `/wiki`-Präfix unter `/ex/confluence/{cloudId}`
erhalten bleibt:

```bash
curl -s 'https://api.atlassian.com/ex/confluence/00000000-0000-0000-0000-000000000000/wiki/api/v2/spaces'
# → {"…","path":"/ex/confluence/00000000-…/wiki/api/v2/spaces"} — Pfad kommt unverändert an
```

### 2.3 Pagination — drei unterschiedliche Schemata

| API | Mechanik | Belegter Fallstrick |
|---|---|---|
| **Jira** | Cursor über `nextPageToken`. `GET/POST /rest/api/3/search` ist **entfernt** (`410 Gone`); nur `/rest/api/3/search/jql`. Kein `total`; Zählung über `POST /rest/api/3/search/approximate-count`. | Beim **POST**-Suchpfad steht der Cursor im **Request-Body**, nicht in der URL. `nextPageToken` kann sich wiederholen → **Endlosschleife**: <https://community.atlassian.com/forums/Jira-questions/JIRA-Search-pagination-with-nextPageToken-doesn-t-updated-on-2nd/qaq-p/3101873> |
| **Confluence v2** | Cursor im **`Link`-Header** (`rel="next"`) **und** im Body unter `_links.next`. Beide sind **relative** URLs. | Relative URL muss gegen die Base aufgelöst werden, *bevor* die Host-Allowlist greift. Wörtlich: „This relative URL will also be available under the `_links.next` property of paginated responses." <https://developer.atlassian.com/cloud/confluence/rest/v2/intro/> |
| **Bitbucket** | Body-Felder `values`, `next` (**absolute** URL), `page`, `pagelen`, `size`. | `next` ist eine vollständige URL → Host muss gegen die Allowlist geprüft werden. |

**Verifikationskommando Bitbucket (live geprüft am 2026-08-09):**

```bash
curl -s 'https://api.bitbucket.org/2.0/repositories/atlassian?pagelen=2' \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(sorted(d.keys()))'
# → ['next', 'page', 'pagelen', 'size', 'values']
```

### 2.4 Fehlerformate — sechs Formen, nicht drei

Alle unten mit `HTTP:%{http_code}` live geprüft am 2026-08-09.

| # | Quelle | Form | Beleg |
|---|---|---|---|
| 1 | Jira | `{"errorMessages":[…],"errors":{…}}` | Jira REST-Doku |
| 2 | Confluence v2 | `{"errors":[{"status","code","title","detail"}]}` | Confluence v2-Doku |
| 3 | Bitbucket (mit Body) | `{"type":"error","error":{"message","detail","data"}}` | `curl 'https://api.bitbucket.org/2.0/repositories?pagelen=2'` → CHANGE-2770 in genau dieser Hülle |
| 4 | **Bitbucket 401** | **völlig leerer Body, 0 Bytes** | `curl -w '%{http_code} %{size_download}' 'https://api.bitbucket.org/2.0/user'` → `401 0` |
| 5 | api.atlassian.com Gateway | `{"timestamp","status","error","message","path"}` | `curl 'https://api.atlassian.com/ex/jira/0000…/rest/api/3/myself'` → HTTP 404 in dieser Form — **vor** Erreichen von Jira, also bei jeder falschen/veralteten cloudId |
| 6 | Atlassian OAuth / accessible-resources | `{"error","error_description"}` (RFC 6749) bzw. `{"code":401,"message":"Unauthorized"}` | `curl -X POST 'https://auth.atlassian.com/oauth/token' -d '{"grant_type":"authorization_code"}'`; `curl 'https://api.atlassian.com/oauth/token/accessible-resources'` |

### 2.5 Plattform-Constraint Windows

Der Windows Credential Manager begrenzt einen Credential-Blob auf **2560 Bytes**:
„This member cannot be larger than **CRED_MAX_CREDENTIAL_BLOB_SIZE** (5\*512) bytes."
(<https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw>).
Das ist das Feld `CredentialBlobSize` von `CREDENTIALW`, also exakt das, was `CredWrite`
mit `CRED_TYPE_GENERIC` schreibt — die Go-Keyring-Bibliotheken erzwingen es entsprechend
(`ErrSetDataTooBig`).

**Konsequenz fürs Design:** Im Keyring liegt **ausschließlich das Refresh- bzw.
API-Token als nackter Blob**. Sämtliche Metadaten (cloudId, Scopes, Zeitstempel,
Credential-Art) liegen in der Config-Datei, nicht im Blob — damit ist das Budget nicht
durch JSON-Overhead angeknabbert.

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
`--context`. **`--hostname` gibt es nicht** — die Site kommt ausschließlich aus dem
Kontext (§4.2, Begründung dort).

Der Pfad ist immer der vollständige API-Pfad:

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
- **Vor jeder schreibenden Operation** schreibt `atl` eine Zeile auf stderr, die Kontext
  und Ziel-Site nennt (`→ context "prod-b" · site acme.atlassian.net`). Das ist die
  Gegenmaßnahme gegen den Falsche-Site-Unfall aus §4.2.

### 3.4 Exit-Codes (an `gh` ausgerichtet)

| Code | Bedeutung |
|---|---|
| 0 | Erfolg |
| 1 | Allgemeiner Fehler, inklusive Usage-Fehler und HTTP 4xx/5xx nach Normalisierung |
| 2 | **Abbruch durch den Nutzer** (Ctrl-C, abgebrochener Browser-Flow, verneinter Prompt) |
| 4 | Authentifizierung: fehlend, ungültig oder abgelaufen |

Code 2 bedeutet bei `gh` Nutzer-Abbruch (`cmdutil.CancelError`), nicht Usage-Fehler
(<https://cli.github.com/manual/gh_help_exit-codes>). Wir übernehmen die
gh-Semantik unverändert, weil Skripte und Agents genau darauf trainiert sind.

**401 und 403 werden allein aus dem Statuscode auf Exit 4 abgebildet**, niemals erst
nach erfolgreichem Body-Parsing — sonst verschluckt die leere Bitbucket-401-Antwort
(§2.4 Form 4) die Auth-Erkennung.

### 3.5 Login-Erlebnis und Ablauf-Handling

- Interaktiv wird **OAuth bevorzugt** (wenigstes Wiederanmelden durch Auto-Refresh);
  API-Token ist der Weg für headless/CI und der empfohlene Default für Bitbucket.
- **Zwei getrennte OAuth-Registrierungen**, weil es zwei Systeme sind (§2.1):
  Jira/Confluence über eine 3LO-App in der Developer Console; Bitbucket über einen
  OAuth-Consumer in den Workspace-Einstellungen. `atl auth login` führt durch den
  jeweils passenden Weg und benennt ihn explizit.
- Beides ist **Bring-Your-Own-App**: Client-ID und Secret kommen vom Nutzer. Grund: ohne
  PKCE und Device Flow (§2.1) dürfte ein öffentlich verteiltes Binary kein
  Client-Secret mitliefern.
- **Ablaufwarnung, je Credential-Art mit echter Datenquelle:**
  - *API-Token:* `atl login` **fragt die gewählte Gültigkeit ab** (1–365 Tage) und legt
    das errechnete Datum als *selbstberichtet* im Kontext ab. Warnung ab 14 Tagen vorher.
    Ohne Angabe gibt es keine Warnung — lieber keine als eine erfundene.
  - *Atlassian 3LO:* es existiert **kein Ablaufdatum**, nur ein gleitendes Fenster. Der
    Kontext speichert den Zeitpunkt des letzten erfolgreichen Refresh; gewarnt wird,
    wenn dieser älter als 76 Tage ist (90 minus 14).
  - *Bitbucket-OAuth:* Access-Token 2 h, Refresh im Hintergrund; keine Nutzerwarnung.
- `atl login --renew` übernimmt Site, E-Mail, Client-ID und Scopes aus dem bestehenden
  Kontext; es bleibt nur der Browser-Klick bzw. das Einfügen des neuen Tokens.
- Ein 401/403 mit abgelaufenem Credential erzeugt **keine** rohe Atlassian-Meldung,
  sondern den nächsten Schritt inklusive URL, plus Exit 4.

**Realistische Erwartung:** Mindestens **einmal jährlich** ist eine manuelle
Neuanmeldung nötig (API-Token: hartes 365-Tage-Limit; 3LO: dokumentiert nur das
rollierende 90-Tage-Fenster). Das Design kann das nicht wegnehmen, nur schmerzfrei machen.

---

## 4. Architektur

### 4.1 Modulschnitt

```
cmd/atl/                    main, Signal-Handling, Exit-Code-Rückgabe
internal/cli/               root-Command, globale Flags, Fehler→Exit-Code-Mapping
internal/config/            Kontexte, Kaskade Flag > ENV > Datei, Cross-Process-Lock
internal/auth/              Authenticator-Interface + Impls
                            (APIToken, AtlassianOAuth, BitbucketOAuth, Exec)
internal/auth/store/        Keyring-Backends (wincred, secret-service) + Fallback
internal/transport/         gehärteter http.Client, Redirect-Policy, Retry,
                            Rate-Limit, Redaction
internal/product/           je Produkt: Base-URL-Resolver + Pagination-Adapter
internal/api/               generischer Request-Layer — Basis von `atl api`
internal/render/            Tabelle / JSON / --jq / --template, TTY-Erkennung
internal/cmd/               die eigentlichen Commands (dünn)
```

**Invariante:** Innerhalb eines Prozesses gibt es genau **einen** Pfad ins Netz —
`internal/transport`. Jede Härtung existiert dadurch nur einmal. Diese Invariante gilt
ausdrücklich **nicht prozessübergreifend**; dafür sorgt der Lock in §4.6.

Convenience-Commands rufen `internal/api` auf und implementieren nichts parallel:
`atl jira issue list` baut denselben Request wie
`atl api jira -X POST /rest/api/3/search/jql`.

### 4.2 Kontext-Modell

Eine Config-Datei (`%APPDATA%\atl\config.yml` bzw. `~/.config/atl/config.yml`) mit
mehreren benannten Kontexten. Ein Kontext enthält:

- Name
- Site-URL und optional gecachte `cloudId` (Jira/Confluence)
- **Bitbucket-Workspace** — eigenes Feld, weil `accessible-resources` keine
  Bitbucket-Workspaces liefert (§2.1) und Bitbucket kein cloudId-Konzept hat
- Credential-Art je Produkt (ein Kontext darf Jira per 3LO und Bitbucket per API-Token
  bedienen)
- optional selbstberichtetes Ablaufdatum, Zeitpunkt des letzten Refresh
- optional `credential-exec`

**Niemals das Secret selbst.**

**Auflösung und Bindung von Credential an Site.** Kontext: `--context` > `ATL_CONTEXT` >
`current-context`. Für Credentials zusätzlich `ATL_TOKEN` / `ATL_JIRA_TOKEN` etc.

Damit ein ENV-Token nie an der falschen Site landet, gelten zwei harte Regeln:

1. Ein ENV-Token gilt **nur** für den aufgelösten Kontext. Ist zusätzlich `ATL_SITE`
   gesetzt und widerspricht der Site des Kontexts, bricht `atl` mit Exit 1 ab.
2. `--context` **und** gesetztes `ATL_TOKEN` ohne passendes `ATL_SITE` ist ein Fehler
   (Exit 1) — nicht ein stiller Mischbetrieb.

Es gibt bewusst **kein `--hostname`**: Site und Credential aus zwei verschiedenen Quellen
zu ziehen ist genau der Weg, auf dem ein `issue create` in der falschen Jira-Instanz
landet. Wer eine andere Site will, wechselt den Kontext.

### 4.3 Auth-Abstraktion

```go
type Authenticator interface {
    Apply(*http.Request) error  // setzt Authorization-Header
    Kind() string               // "api-token" | "atlassian-oauth" | "bitbucket-oauth" | "exec"
}
```

Vier Implementierungen:

1. **APIToken** — Basic Auth, `email:token`.
2. **AtlassianOAuth** — 3LO-Bearer für Jira/Confluence; Rotation mit 10-Minuten-Leeway.
3. **BitbucketOAuth** — eigener Consumer, eigene Endpoints, 2-h-Access-Token (§2.1).
4. **Exec** — `kubectl`-Vorbild: führt ein konfiguriertes Kommando aus und liest den
   Token von dessen stdout. Damit sind Vault, TPM oder ein späterer Broker anschließbar.

**Credential-Art-Erkennung (klassisch vs. scoped).** Der Probe-Request klassifiziert
**nur bei einem 2xx**. Konkret: `GET /rest/api/3/myself` wird gegen *beide* Kandidaten-
Basen versucht; die erste 2xx-Antwort gewinnt und wird im Kontext vermerkt.

- Beide Basen antworten nicht-2xx → **Auth-Fehler, Exit 4**. Es wird *nichts*
  klassifiziert und *nichts* persistiert. (Sonst würde ein vertipptes E-Mail-Feld
  dauerhaft als „scoped" eingefroren und jeder Folgeaufruf liefe in den Gateway-404 aus
  §2.4 Form 5.)
- 403 ist ein eigener Ausgang: erreichbar, aber Scopes fehlen — mit einer Meldung, die
  das sagt, nicht mit einer Klassifikation.
- Die Klassifikation wird bei der nächsten Auth-Störung **neu bewertet**, nicht auf
  Lebenszeit festgeschrieben.

### 4.4 Credential-Speicherung

- **Default:** OS-Keyring (Windows Credential Manager, Linux Secret Service/libsecret).
  Gespeichert wird nur das nackte Token (§2.5), Metadaten liegen in der Config.
- **Kein stiller Fallback.** Fehlt der Keyring oder lehnt er den Blob ab
  (`ErrSetDataTooBig` bzw. `ERROR_INVALID_PARAMETER` aus `CredWrite`), bricht
  `atl login` mit klarer Meldung ab und nennt genau zwei Auswege: Token per stdin in den
  Fallback-Store oder `--insecure-storage`. *Begründung:* `gh` fällt still auf Plaintext
  zurück und schickt in einem Fall bei Keychain-Fehlern sogar unauthentifizierte
  Requests (<https://github.com/cli/cli/issues/10108>,
  <https://github.com/cli/cli/issues/8954>, <https://github.com/cli/cli/issues/13317>).
  Dieses Verhalten erben wir nicht.
- **Fallback-Datei** nur mit Passphrase-Ableitung (Argon2id → AES-256-GCM). Ohne
  Passphrase wäre es Obfuskation, nicht Verschlüsselung. Dateirechte `0600` (Linux) bzw.
  Owner-only-ACL (Windows).

### 4.5 Transport-Härtung

- TLS-Minimum 1.2; kein Schalter, der die Zertifikatsprüfung abschaltet.
- **Host-Allowlist:** `api.atlassian.com`, `auth.atlassian.com`, `api.bitbucket.org`,
  `bitbucket.org` (OAuth, §2.1) sowie Sub-Domains von `atlassian.net`.
  **Matching-Algorithmus, exakt:** Hostname wird lowercase-normalisiert und IDNA-kodiert;
  danach gilt Treffer bei exakter Gleichheit oder wenn der Host auf `.atlassian.net`
  endet **und** genau ein zusätzliches Label trägt. `evil.atlassian.net.attacker.com`
  und `a.b.atlassian.net` fallen damit durch.
- Die Allowlist gilt auch für gefolgte Pagination-URLs — **nach** Auflösung relativer
  URLs gegen die Base (§5).
- **Redirect-Policy:** Authorization-Header wird beim Host-Wechsel verworfen. Ein
  Redirect auf einen Host außerhalb der Allowlist ist nur erlaubt, wenn der
  Authorization-Header fällt (Download-Umleitungen auf Media-Hosts, siehe V-4).
- Timeouts (Connect/Response/Gesamt), begrenztes Retry mit exponentiellem Backoff für
  429/5xx, `Retry-After` wird respektiert (auch in HTTP-Date-Form, mit Obergrenze).
- **Redaction** im Transport-Layer: Tokens werden in jeder Ausgabe inklusive
  Fehlermeldungen und Panics maskiert.

### 4.6 Nebenläufigkeit: Refresh-Token-Rotation

Rotierende Refresh-Tokens vertragen keine parallele Einlösung: Zwei gleichzeitige
`atl`-Aufrufe (Shell-Pipeline, parallel arbeitender Agent, Cron plus Interaktiv) würden
dasselbe Refresh-Token einlösen. Innerhalb des 10-Minuten-Leeway gewinnt der letzte
Schreiber und das andere Token verwaist; außerhalb wertet Atlassian die Wiederverwendung
als Kompromittierung und **entzieht den gesamten Grant** — der Nutzer muss sich neu
autorisieren.

Deshalb: **Cross-Process-Lock** (Dateilock im Config-Verzeichnis, benannter Mutex unter
Windows) um die gesamte Sequenz *lesen → tauschen → zurückschreiben*. Nach dem Erwerb
des Locks wird der Store **erneut gelesen** — meist hat der andere Prozess den Refresh
schon erledigt. Ist der Lock belegt, wird mit Timeout gewartet; läuft der ab, Exit 4 mit
klarer Meldung. Ein atomarer *Schreibvorgang* allein löst das Problem nicht, er
verhindert nur zerrissene Dateien.

### 4.7 Agent-Hygiene (explizite Anforderung)

- **`atl auth token` existiert nicht** — bewusste Abweichung von `gh`.
- Kein Debug-/Verbose-Flag zeigt jemals den `Authorization`-Header.
- **stdin schlägt ENV.** Ein Token in `ATL_TOKEN` wird an *jeden* Kindprozess vererbt und
  ist unter Linux über `/proc/<pid>/environ` vom selben User lesbar — dieselbe
  Bedrohungsklasse, die wir bei argv zu Recht vermeiden. Die Dokumentation nennt diesen
  Preis ausdrücklich und empfiehlt ENV nur für CI-Runner, die ohnehin nichts anderes
  können.
- Secrets werden **nie** als Argv übergeben.
- Empfohlenes Muster: ein **eigener Kontext für Agents** mit eng gescoptem, kurzlebigem
  Token; der persönliche Kontext bleibt davon getrennt.
- **Ehrliche Grenze, die dokumentiert wird:** Läuft ein Agent als derselbe OS-User, kann
  keine Userland-Maßnahme ihn dauerhaft vom Keyring aussperren. `atl` verhindert das
  versehentliche Leaken und die Weiterverwendung, nicht den gezielten Zugriff eines
  gleichberechtigten Prozesses. Wer mehr braucht, nimmt `credential-exec` mit einem
  Broker unter eigenem OS-User.

### 4.8 Bewusst offen gelassen

Der schmale `Authenticator` (§4.3) plus `Exec`-Implementierung ist die Sollbruchstelle
für einen späteren Credential-Broker im ssh-agent-Stil. Er ist **nicht Teil von v1**,
aber sein Einbau wäre eine zusätzliche Implementierung, kein Umbau.

---

## 5. Pagination-Adapter

Die nächste Seite ist **nicht immer eine URL** — bei Jiras POST-Suchpfad ist sie derselbe
Endpoint mit geändertem Request-Body. Das Interface gibt deshalb einen vollständigen
Request zurück, keinen String:

```go
type NextRequest struct {
    Method string
    URL    string          // bereits absolut aufgelöst
    Body   json.RawMessage // nil bei GET
}

type Paginator interface {
    // Next liefert nil, wenn keine weitere Seite existiert.
    Next(resp *http.Response, body []byte) (next *NextRequest, items []json.RawMessage, err error)
}
```

- **Jira:** liest `nextPageToken`; bei POST `/rest/api/3/search/jql` wird der Cursor in
  den **Body** der Folgeanfrage geschrieben, Methode und URL bleiben gleich.
- **Confluence:** parst den `Link`-Header auf `rel="next"`, fällt auf `_links.next` im
  Body zurück (§2.3). Beide sind relativ und werden gegen die Kontext-Base aufgelöst,
  **bevor** die Allowlist prüft.
- **Bitbucket:** nimmt `next` (absolut) aus dem Body, prüft den Host gegen die Allowlist.

**Abbruchbedingungen, präzise:**

| Situation | Verhalten |
|---|---|
| Leere Seite **ohne** Folge-Cursor | Sauberes Ende. `[]` bzw. bisher gesammelte Items, **Exit 0** |
| Leere Seite **mit** Folge-Cursor, der schon gesehen wurde | Loop-Guard: Abbruch mit Fehler |
| Cursor identisch zu einem bereits gesehenen | Loop-Guard: Abbruch mit Fehler (dokumentierter Jira-Bug, §2.3) |
| Seitenlimit erreicht (Default 100, per Flag änderbar) | Abbruch mit klarer Meldung, keine stille Kürzung |

Ein Treffer mit 0 Ergebnissen und eine Ergebnismenge, die ein exaktes Vielfaches der
Seitengröße ist, sind **normale Fälle** und dürfen nie als Endlosschleife gemeldet werden.

Ausgabe von `--paginate` ist ein zusammengeführtes JSON-Array, streamend geschrieben.
Bricht die Paginierung mitten im Stream ab, darf **kein halb geschriebenes Array** auf
stdout stehen bleiben.

---

## 6. Fehlernormalisierung

Ein Normalisierer übersetzt die sechs Formen aus §2.4 in:

```go
type APIError struct {
    Status   int
    Product  string
    Messages []string
    Fields   map[string]string  // Jira-Feldfehler
    Raw      json.RawMessage
}
```

Regeln:

- **Der Statuscode entscheidet zuerst.** 401/403 → Exit 4, unabhängig davon, ob ein Body
  existiert oder parsbar ist.
- **Leerer oder nicht-JSON-Body** ist ein regulärer Fall mit eigenem Zweig, kein
  Unmarshal-Fehler.
- Ein `404` in der Gateway-Form (§2.4 Form 5) erzeugt zusätzlich den Hinweis, dass die
  gecachte `cloudId` veraltet sein könnte, samt Kommando zum Neuauflösen.
- `410 Gone` auf einem Jira-Suchpfad erzeugt den gezielten Hinweis auf
  `/rest/api/3/search/jql` (§2.3).

---

## 7. Testing

| Schicht | Inhalt |
|---|---|
| Unit | Gegen `httptest`-Server mit Golden Files. Kein Netzwerk, deterministisch. |
| CLI-Level | `testscript` (rogpeppe/go-internal): echte Binary-Aufrufe, Prüfung von stdout, stderr und Exit-Code. |
| Store | Injizierter Fake-Keyring — Credential-Lebenszyklus ohne OS-Abhängigkeit. |
| Nebenläufigkeit | `go test -race` plus Multi-Prozess-Harness für §4.6. |
| Integration | `-tags integration` gegen eine Scratch-Site, nur manuell. Klärt V-0 bis V-4. |

### P1 — muss vor dem Merge grün sein

| # | Test | Erwartung |
|---|---|---|
| 1 | `TestBaseURL_Matrix_AllCells` | Jede Zelle aus §2.2 mit kanonischem Pfad; exakte End-URL, **kein doppeltes Segment** (`/rest/api/3/rest/api/3`, `/wiki/api/v2/wiki/api/v2`, `/2.0/2.0`) |
| 2 | `TestPaginate_JiraPostSearchJql_CursorInBody` | Seite 2 ist ein POST auf dieselbe URL mit `nextPageToken` im Body |
| 3 | `TestPaginate_Confluence_RelativeLinkHeader` | Relative URL wird gegen die Base aufgelöst, *dann* Allowlist-geprüft |
| 4 | `TestPaginate_Confluence_LinkHeaderStripped_FallsBackToLinksNext` | `_links.next` greift |
| 5 | `TestErrors_Bitbucket401_EmptyBody` | Exit **4**, verständliche Meldung, kein Unmarshal-Fehler |
| 6 | `TestErrors_GatewayShape_404_HintsStaleCloudId` | Normalisiert, Hinweis auf veraltete cloudId |
| 7 | `TestErrors_OAuthTokenEndpoint_RFC6749Shape` | Normalisiert, Exit 4 |
| 8 | `TestPaginate_EmptyPage_NoCursor_TerminatesCleanly` | `[]`, **Exit 0**, kein Loop-Guard-Fehler |
| 9 | `TestPaginate_EmptyPage_WithSeenCursor_LoopGuardFires` | Exit ≠ 0, explizite Meldung |
| 10 | `TestPaginate_NextURLForeignHost` | Abbruch **vor** dem Request |
| 11 | `TestAllowlist_SuffixSpoof` | `evil.atlassian.net.attacker.com`, `A.B.ATLASSIAN.NET`, Punycode-Variante — alle abgelehnt |
| 12 | `TestProbe_BothBasesFail_IsAuthError_NotClassification` | Exit 4; **keine** Credential-Art im Kontext geschrieben |
| 13 | `TestProbe_403InsufficientScopes` | Eigene Meldung, keine Klassifikation als „scoped" |
| 14 | `TestKeyringUnavailable_NoSilentFallback` | Exit ≠ 0, nennt stdin-Fallback und `--insecure-storage` |
| 15 | `TestKeyringBlobTooBig_LoudFallback` | Injiziertes `ErrSetDataTooBig` → Fallback **und** stderr-Warnung |
| 16 | `TestRedaction_TokenNeverAppears` | Token-Muster fehlt in stdout, stderr und im Panic-Pfad |
| 17 | `TestContextIsolation_EnvTokenWithExplicitContext` | Exit 1; niemals stiller Cross-Site-Schreibzugriff |
| 18 | `TestMutatingCommand_PrintsTargetSite` | stderr nennt Kontext und Site vor der Schreiboperation |
| 19 | `TestRefreshRotation_TwoProcessesRace` | Genau ein Tausch; der andere wartet und liest neu; am Ende genau ein gültiges Token |
| 20 | `TestJira410_HintsAtSearchJql` | Meldung nennt `/rest/api/3/search/jql` |
| 21 | `TestBitbucketOAuth_UsesOwnEndpoints` | Token-Request geht an `bitbucket.org/site/oauth2/access_token`, **nicht** an `auth.atlassian.com` |
| 22 | `TestExitCode_UserCancel_Is2` | Ctrl-C bzw. abgebrochener Browser-Flow → Exit 2, nicht 1 |

### P2

`TestRedirect_CrossHost_DropsAuthorizationHeader`; `TestRetry_429_RespectsRetryAfter`
(inkl. HTTP-Date und absurdem Wert → gedeckelt); `TestOutput_TTYvsPipe`, `NO_COLOR`,
`--json` am TTY, `--jq` auf einem Fehlerobjekt; `TestExpiryWarning_ApiToken_14Days`;
`TestExpiryWarning_OAuth_NotEmittedWithoutData`; `TestNoAuthTokenCommand`;
`TestVerboseNeverPrintsAuthorizationHeader`;
`TestExec_NonZeroExit / EmptyStdout / Timeout`; `TestPaginate_PageLimitReached`;
`TestPaginate_StreamingOutput_NoHalfWrittenArrayOnMidStreamError`.

### P3

Windows: `os.UserConfigDir()`-Pfad, Owner-only-ACL, VT-Processing. Argon2id-Parameter;
falsche Passphrase → klare Meldung statt Panic. Completion-Skripte für vier Shells.

### Nicht unit-testbar — anders abgedeckt

V-0 bis V-4 (§9) brauchen echte Credentials und laufen unter `-tags integration` gegen
eine Scratch-Site, **bevor** die jeweilige Task geschlossen wird; die gemessenen Werte
werden in §2 nachgetragen. Keyring-Verhalten (echte `CredWrite`-Ablehnung, fehlendes
libsecret, gesperrter Keyring, keine D-Bus-Session) wird als manuelle Matrix auf einer
Windows-VM und einer headless Linux-Box geprüft. Supply-Chain (§8) wird über
CI-Assertions verifiziert, nicht über Tests.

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

| ID | Punkt | Status | Wann |
|---|---|---|---|
| **V-0** | Funktionieren **scoped** API-Tokens auch gegen `{site}.atlassian.net`, oder nur gegen `api.atlassian.com/ex/…`? Eine Zeile: derselbe Token gegen beide Hosts auf `/rest/api/3/myself`. | **blockierend** | **Vor** der Implementierung von §4.3. Fällt die Antwort anders aus, ändert sich die Matrix §2.2 und der Probe entfällt möglicherweise ganz. |
| V-1 | Byte-Größe von Refresh- und API-Token gegen das 2560-Byte-Limit (§2.5) | offen | Beim ersten echten Login, vor Abschluss des Stores |
| V-2 | Existiert ein **absolutes** Maximum für 3LO-Refresh-Tokens? (Doku sagt nein) | offen, nicht blockierend | Beobachtung im Betrieb; Design ist für beide Fälle korrekt |
| V-3 | Genaues Scope-Set für Bitbucket `repo list` und `pr list` | offen | Bei Implementierung der Bitbucket-Commands |
| V-4 | Auf welche Hosts leiten Attachment-/Datei-Downloads um (Media-Hosts)? | offen | Redirect-Kette einmal live aufzeichnen, Allowlist-Regel §4.5 daran nachschärfen |

V-0 blockiert die betroffene Task, nicht die Planung. Die übrigen sind vor dem Abschluss
ihrer jeweiligen Task zu klären — nicht danach.
