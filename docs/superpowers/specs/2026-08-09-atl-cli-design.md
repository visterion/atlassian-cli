# `atl` — Unified CLI für Atlassian Cloud (Jira, Confluence, Bitbucket)

**Datum:** 2026-08-09
**Status:** Freigegeben. Zehn adversarische Review-Runden, jede mit einem frischen
Reviewer ohne Kenntnis der vorherigen. Runde 10 (Bestätigung): Verdikt `ready`, keine
Critical- oder Major-Findings.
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
ausdrücklich als *unbestätigt* markierten, die in §9 als Verifikationspunkte stehen.
Sie sind die Grundlage des Designs; wer sie ändert, ändert das Design.

### 2.1 Authentifizierung — zwei getrennte OAuth-Welten

Atlassian 3LO und Bitbucket OAuth sind **verschiedene Systeme**. Ein 3LO-Token aus der
Developer Console authentifiziert nicht gegen die Bitbucket-API.

| Fakt | Beleg |
|---|---|
| Bitbucket **App Passwords** wurden am **28.07.2026 permanent entfernt** (Brownouts ab 09.06.2026). Empfehlung: „All integrations using app passwords should start using API tokens with scopes immediately." | <https://support.atlassian.com/bitbucket-cloud/docs/using-app-passwords/> |
| Bitbucket-API mit Atlassian-API-Token: Basic Auth mit **Atlassian-Account-E-Mail** (nicht Bitbucket-Username) + Token, gegen `api.bitbucket.org/2.0`. Token **muss** Scopes tragen (z. B. `read:repository:bitbucket`). | <https://support.atlassian.com/bitbucket-cloud/docs/using-api-tokens/> |
| **Bitbucket OAuth ist eigenständig:** Consumer werden in den **Workspace-Einstellungen von Bitbucket** angelegt, nicht in der Atlassian Developer Console. Endpoints: `https://bitbucket.org/site/oauth2/authorize` und `https://bitbucket.org/site/oauth2/access_token`. **Access-Tokens laufen nach 2 Stunden ab**, Refresh-Tokens werden mitgeliefert. | <https://support.atlassian.com/bitbucket-cloud/docs/use-oauth-on-bitbucket-cloud/>; live 2026-08-09: `curl -X POST https://bitbucket.org/site/oauth2/access_token -d grant_type=client_credentials` → HTTP 400 `unauthorized_client` |
| Jira/Confluence Basic Auth: `base64(email:api_token)` im `Authorization: Basic`-Header. Passwort-Auth ist deprecated. | <https://developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis/> |
| Atlassian-API-Tokens: Ablauf frei wählbar **1–365 Tage**, Default 1 Jahr. | <https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/> |
| **cloudId ohne Auth ermittelbar:** `GET {site}/_edge/tenant_info` liefert `{"cloudId":"…"}`. Live 2026-08-09: `curl 'https://ecosystem.atlassian.net/_edge/tenant_info'` → HTTP 200, `{"cloudId":"fff89a1a-52c8-11e5-91b2-3c15c2bd8caa-ecosystem"}` | eigener Live-Aufruf |
| `https://api.atlassian.com/oauth/token/accessible-resources` liefert Sites samt cloudId, ist aber **OAuth-only** (unauthentifiziert HTTP 401) und liefert **keine Bitbucket-Workspaces**. | <https://developer.atlassian.com/cloud/oauth/getting-started/implementing-oauth-3lo/>; live: `{"code":401,"message":"Unauthorized"}` |
| Atlassian 3LO: `client_secret` beim Token-Exchange **zwingend**; **kein PKCE**, **kein Device Flow** (Stand der Quelle: 21.05.2024, siehe V-6). Token-Endpoint `https://auth.atlassian.com/oauth/token`. | <https://developer.atlassian.com/cloud/oauth/getting-started/implementing-oauth-3lo/>, <https://community.developer.atlassian.com/t/oauth-2-0-with-proof-key-for-code-exchange-pkce/80173> |
| 3LO Rotating Refresh Tokens: jede Nutzung gibt ein neues Refresh-Token aus und **setzt das 90-Tage-Inaktivitätsfenster zurück**; altes Token wird deaktiviert; Reuse-Leeway 10 Minuten; Scope `offline_access` nötig. Ein **absolutes** Maximum ist **nicht dokumentiert**. | <https://developer.atlassian.com/cloud/jira/platform/oauth-2-3lo-apps/> |
| **UNBESTÄTIGT (V-0, blockierend):** ob **scoped** API-Tokens ausschließlich gegen `api.atlassian.com/ex/…` funktionieren und gegen die Site-URL scheitern. Zwei Abrufe derselben Seite lieferten widersprüchliche Lesarten; die Seite zeigt curl-Beispiele mit **beiden** Hosts. | Quelle stützt die Aussage **nicht** eindeutig |
| **Es gibt keine öffentliche API zum Ausstellen oder Abfragen von API-Tokens.** Erneuerung ist immer ein manueller Browser-Schritt auf `id.atlassian.com/manage/api-tokens`. | kein solcher Endpoint dokumentiert |

**Empfohlener Default für Bitbucket in v1:** scoped API-Token (dokumentiert, ein
Registrierungsschritt weniger). Bitbucket-OAuth ist ein vollwertiger, aber optionaler
zweiter Provider.

### 2.2 Base-URLs und URL-Komposition

Eine Base besteht aus **Origin plus optionalem Gateway-Präfix**. Der vollständige
Produktpfad kommt vom Aufrufer. Es gilt ausnahmslos:

```
finalURL = base + path          // reine String-Konkatenation
```

**Warum das explizit dasteht:** Beim Gateway ist die Base `…/ex/confluence/{cloudId}` —
sie trägt also einen Pfadanteil. Wer hier RFC-3986-Auflösung (`url.URL.ResolveReference`)
verwendet, verliert bei einem wurzelabsoluten Verweis wie `/wiki/api/v2/pages?cursor=X`
das gesamte `/ex/confluence/{cloudId}`-Präfix und landet auf dem nackten Gateway. Das ist
die konkrete Falle für Confluence-Pagination (§5).

| Credential | Jira | Confluence | Bitbucket |
|---|---|---|---|
| Klassischer API-Token (Basic) | `https://{site}` | `https://{site}` | nicht anwendbar |
| Scoped API-Token | `https://api.atlassian.com/ex/jira/{cloudId}` | `https://api.atlassian.com/ex/confluence/{cloudId}` | `https://api.bitbucket.org` (Basic: E-Mail + Token) |
| Atlassian 3LO (Bearer) | `https://api.atlassian.com/ex/jira/{cloudId}` | `https://api.atlassian.com/ex/confluence/{cloudId}` | **nicht unterstützt** |
| Bitbucket-OAuth (Bearer) | nicht anwendbar | nicht anwendbar | `https://api.bitbucket.org` |

`{site}` ist der konfigurierte Host des Kontexts — `acme.atlassian.net` **oder** eine
Custom Domain (§4.5). Die Pfade lauten immer vollständig: `/rest/api/3/…` (Jira),
`/wiki/api/v2/…` (Confluence), `/2.0/…` (Bitbucket).

**Verbleibende Unsicherheit:** ob unter `/ex/confluence/{cloudId}` das `/wiki`-Präfix
tatsächlich erhalten bleiben muss, ist **nicht** bewiesen — der frühere „Beleg" war eine
404-Antwort des Gateways, die den Anfragepfad lediglich zurückspiegelt. Siehe V-5.

### 2.3 Pagination — sechs unterschiedliche Schemata

**Die Paginierung hängt am Response-Shape, nicht am Produkt.** Jira allein benutzt drei
verschiedene Formen — wer nur `nextPageToken` implementiert, kürzt bei den übrigen
Endpoints still auf eine Seite.

| Shape | Vorkommen | Mechanik | Belegter Fallstrick |
|---|---|---|---|
| **Jira-Cursor** | `/rest/api/3/search/jql`, als GET **und** POST | `nextPageToken` plus **`isLast`**. `GET/POST /rest/api/3/search` ist **entfernt** (`410 Gone`). Kein `total`; Zählung über `POST /rest/api/3/search/approximate-count`. Items im Feld **`issues`**. Belegt: `SearchAndReconcileResults → ['isLast','issues','names','nextPageToken','schema','warnings']` | Beim **POST**-Suchpfad steht der Cursor im **Request-Body**, nicht in der URL. `nextPageToken` kann sich wiederholen → **Endlosschleife**: <https://community.atlassian.com/forums/Jira-questions/JIRA-Search-pagination-with-nextPageToken-doesn-t-updated-on-2nd/qaq-p/3101873> |
| **Jira-Offset (`PageBean`)** | `/rest/api/3/project/search`, `/rest/api/3/field/search`, `/rest/api/3/issue/{key}/changelog` | `startAt` / `maxResults` / `total` / `isLast`, **`nextPage` optional**. Items im Feld **`values`** | Swagger: `PageBeanProject → ['isLast','maxResults','nextPage','self','startAt','total','values']`. **Live geprüft 2026-08-09 an `ecosystem.atlassian.net/rest/api/3/project/search`: `nextPage` fehlte ganz** (`['isLast','maxResults','self','startAt','total','values']`). Das bestätigt §5: `nextPage` wird nie ausgewertet. Ebenfalls live bestätigt: Request `maxResults=500` → Antwort `maxResults: 100` |
| **Jira-Offset ohne `isLast`** | `/rest/api/3/issue/{key}/comment`, `/issue/{id}/worklog`, `/dashboard`, `/issue/{id}/changelog/list` | `startAt` / `maxResults` / `total`, **kein** Cursor, **kein** `isLast`. Das Items-Feld **wechselt pro Endpoint** | Belegt: `PageOfComments → ['comments',…]`, `PageOfWorklogs → ['worklogs',…]`, `PageOfChangelogs → ['histories',…]`, `PageOfDashboards → ['dashboards',…]`. Ende nur an der unvollen oder leeren Seite erkennbar — `total` ist hier laut Swagger die Seitenlänge, nicht die Gesamtzahl (§5) |
| **Jira-Bare-Array** | `/rest/api/3/users/search`, `/user/search`, `/users` und fünf weitere User-Endpoints | Antwort ist ein **nacktes JSON-Array**, kein Umschlag; Paginierung nur über die Query-Parameter `startAt`/`maxResults` | Belegt: `/rest/api/3/users/search` liefert laut Swagger `{"type":"array","items":{"$ref":"…/User"}}` — kein `$ref` auf einen PageBean. Ohne `total` ist das Ende nur an einer unvollen Seite erkennbar |
| **Confluence v2** | alle v2-Endpoints | Cursor im **`Link`-Header** (`rel="next"`) **und** im Body unter `_links.next`. Beide **wurzelabsolut** wie `/wiki/api/v2/pages?limit=5&cursor=…`. Items im Feld **`results`** | Muss per Konkatenation an die Base gehängt werden, **nicht** per RFC-3986-Auflösung (§2.2). Wörtlich: „This relative URL will also be available under the `_links.next` property of paginated responses." <https://developer.atlassian.com/cloud/confluence/rest/v2/intro/> |
| **Bitbucket** | alle 2.0-Endpoints | `next` (**absolute** URL), `page`, `pagelen`, `size`. Items im Feld **`values`** | `next` ist eine vollständige URL → Host muss gegen die Allowlist geprüft werden |

**Verifikationskommando Bitbucket (live geprüft am 2026-08-09):**

```bash
curl -s 'https://api.bitbucket.org/2.0/repositories/atlassian?pagelen=2' \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print(sorted(d.keys()))'
# → ['next', 'page', 'pagelen', 'size', 'values']
```

### 2.4 Fehlerformate — acht Formen

Alle live geprüft am 2026-08-09.

| # | Quelle | Form | Beleg |
|---|---|---|---|
| 1 | Jira | `{"errorMessages":[…],"errors":{…}}` | Jira REST-Doku |
| 2 | Confluence v2 | `{"errors":[{"status","code","title","detail"}]}` | `curl 'https://ecosystem.atlassian.net/wiki/api/v2/spaces'` → HTTP **404** `{"errors":[{"status":404,"code":"NOT_FOUND",…}]}` |
| 3 | Bitbucket (Basic, mit Body) | `{"type":"error","error":{…},"data":{…}}` — beachte das **zusätzliche `data` auf oberster Ebene** | `curl 'https://api.bitbucket.org/2.0/repositories?pagelen=2'` → HTTP 410 |
| 4 | Bitbucket 401 **mit Basic** | **völlig leerer Body, 0 Bytes** | `curl -w '%{http_code} %{size_download}' 'https://api.bitbucket.org/2.0/user'` → `401 0` |
| 5 | Bitbucket 401 **mit Bearer** | `{"type":"error","error":{"message":"Token is invalid, expired, or not supported for this endpoint."}}` | `curl -H 'Authorization: Bearer garbage' 'https://api.bitbucket.org/2.0/user'` → 401, 105 Bytes |
| 6 | api.atlassian.com Gateway | `{"timestamp","status","error","message","path"}` | `curl 'https://api.atlassian.com/ex/jira/0000…/rest/api/3/myself'` → HTTP 404 — **vor** Erreichen von Jira, also bei jeder falschen/veralteten cloudId |
| 7 | **Site-URL, unauthentifiziert** | **Klartext/HTML**, kein JSON: `Client must be authenticated to access this resource.` mit `Content-Type: text/html` | `curl -w '%{http_code} %{content_type}' 'https://ecosystem.atlassian.net/rest/api/3/myself'` → `401 text/html;charset=UTF-8`, 53 Bytes |
| 8 | Atlassian OAuth / accessible-resources | `{"error","error_description"}` (RFC 6749) bzw. `{"code":401,"message":"Unauthorized"}` | `curl -X POST 'https://auth.atlassian.com/oauth/token' -d '{"grant_type":"authorization_code"}'`; `curl 'https://api.atlassian.com/oauth/token/accessible-resources'` |

Form 7 ist besonders relevant: Sie tritt auf dem **häufigsten** Pfad auf — klassischer
API-Token gegen die Site-URL, Token abgelaufen.

### 2.5 Plattform-Constraint Windows

Der Windows Credential Manager begrenzt einen Credential-Blob auf **2560 Bytes**:
„This member cannot be larger than **CRED_MAX_CREDENTIAL_BLOB_SIZE** (5\*512) bytes."
(<https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw>).
Das ist `CredentialBlobSize` von `CREDENTIALW`, also exakt das, was `CredWrite` mit
`CRED_TYPE_GENERIC` schreibt; die Go-Keyring-Bibliotheken erzwingen es entsprechend
(`ErrSetDataTooBig`).

**Konsequenz:** Im Keyring liegen ausschließlich **nackte Tokens**, je ein Eintrag
(§4.4). Sämtliche Metadaten liegen in der Config-Datei, damit kein JSON-Overhead das
Budget frisst.

---

## 3. Verhalten aus Nutzersicht

### 3.1 Command-Oberfläche

```
atl auth   login | logout | status | refresh | whoami            # KEIN `atl auth token`
atl api    jira | confluence | bitbucket  <path>                 # Herzstück
atl config get | set | unset | list
atl context list | use | show | create | delete | rename | refresh-cloudid
atl completion  bash | zsh | fish | powershell
atl version

atl jira       issue list | issue view
atl confluence page list  | page view
atl bitbucket  repo list  | pr list | pr view
```

`atl login`, `atl logout`, `atl whoami` sind Top-Level-Aliase auf die
`atl auth …`-Varianten (oc-Gewohnheit), ohne die gh-Struktur aufzugeben.

**Kontextwechsel heißt `atl context use`, nicht `atl auth switch`.** Ein zweiter Name für
dieselbe Operation war ein Überbleibsel aus der gh-Anlehnung und ist gestrichen — `gh auth
switch` wechselt dort den *Account*, was bei uns der Kontext ist.

**Vollständige Liste der nicht-generischen Flags** (damit nichts pro Task neu erfunden
wird):

| Flag | Command | Zweck |
|---|---|---|
| `--renew` | `atl login` | Übernimmt Site, E-Mail, Client-ID, Scopes aus dem Kontext |
| `--token-stdin` | `atl login` | Token von stdin lesen — der empfohlene nicht-interaktive Weg |
| `--store keyring\|file\|insecure` | `atl login` | Wahl des Credential-Stores. `file` = passphrasengeschützt (§4.4) |
| `--passphrase-file PATH` | `atl login` | Passphrase für `--store file`; Alternative: `ATL_STORE_PASSPHRASE`. **Nie** als Argv |
| `--insecure-storage` | `atl login` | Kurzform für `--store insecure`, nur explizit |
| `--slurp` | `atl api` | Mit `--paginate`: Array der vollständigen Seitenobjekte statt der zusammengeführten Items (Flagname von `gh` übernommen) |
| `--token-expires-in DAYS` | `atl login` | Selbstberichtete Token-Gültigkeit für den headless Pfad — interaktiv wird gefragt (§3.5) |
| `--orphans` | `atl context delete` | Entfernt Keyring-Einträge ohne zugehörigen Kontext |
| `--json` | global | Erzwingt JSON auch am TTY |
| `--cloud-id` | `atl login`, `atl context create` | Manuelle cloudId, wenn die automatische Ermittlung scheitert (§4.2) |
| `--site` | `atl login` | Site-Host ohne Rückfrage — ohne dieses Flag ist der headless-Weg aus §4.4 auf einer frischen Maschine nicht durchführbar |
| `--email` | `atl login` | Basic-Auth-Benutzer ohne Rückfrage, gleicher Grund |
| `--product` | `atl login` | Produkt, für das das Credential gilt. Nötig, weil der Keyring-Schlüssel produktbezogen ist (§4.4) und der Probe nur für konfigurierte Produkte läuft |
| `--bitbucket-workspace` | `atl login`, `atl context create` | Bitbucket-Workspace ohne Rückfrage — eigenes Feld, weil `accessible-resources` keine Workspaces liefert (§2.1) |
| `--oauth` | `atl login` | Startet den 3LO-Browser-Flow statt nach einem API-Token zu fragen |
| `--client-id` | `atl login --oauth` | Client-ID der eigenen 3LO-App. Kein Geheimnis |
| `--client-secret-stdin`, `--client-secret-file` | `atl login --oauth` | Client-Secret ausschließlich über stdin oder Datei — **nie** als Flag-Wert (§4.7) |
| `--scope` | `atl login --oauth` | Scope, wiederholbar; Default siehe V-11 |
| `--redirect-uri` | `atl login --oauth` | Vollständige Callback-URL, nicht nur ein Port: Atlassian verlangt sie **verbatim** so registriert, inklusive Pfad. Nur `http` auf einen Loopback-Host |
| `--no-browser` | `atl login --oauth` | Gibt die Autorisierungs-URL aus, statt einen Browser zu starten — für Remote-Sessions |
| `--store` | global, nicht nur `atl login` | Die Store-Wahl wird im Kontext gespeichert (§4.2, Feld `store`); dieses Flag und `ATL_STORE` überschreiben sie für einen Aufruf |
| `--purge` | `atl logout` | Entfernt zusätzlich die Kontextzeile aus der Config |
| `--max-pages N` | `atl api` | Seitenlimit für `--paginate`, Default 100 |
| `--context` | global | Kontextwahl |

### 3.2 `atl api` — Flags identisch zu `gh api`

`-X/--method`, **`-F/--field` (typisiert)**, **`-f/--raw-field` (String)**,
`-H/--header`, `--paginate`, `--max-pages`, `--jq`, `--template`, `-i/--include`,
`--input -` (stdin), `--context`.

**Die Belegung von `-f` und `-F` ist die von `gh`, nicht die intuitive.** Wörtlich aus
dem gh-Manual (<https://cli.github.com/manual/gh_api>): „**-F, --field** … Add a *typed*
parameter in key=value format"; „**-f, --raw-field** … Add a *string* parameter in
key=value format". Wer das vertauscht, schickt `{"maxResults":"50"}` statt `50` — und
verliert genau den Vorteil, wegen dem wir `gh` nachbauen.

**Array-Parameter** folgen ebenfalls `gh`: `-F 'fields[]=summary' -F 'fields[]=status'`
erzeugt ein JSON-Array, `key[subkey]=` ein verschachteltes Objekt. Das ist nicht kosmetisch
— `POST /rest/api/3/search/jql` erwartet `fields` laut Swagger als `array of string`, ein
Komma-String wäre der falsche Typ.

**`--hostname` gibt es nicht** — die Site kommt ausschließlich aus dem Kontext (§4.2).

**Kombinationen mit `--paginate`, ausdrücklich festgelegt** (hier weichen wir bewusst von
`gh` ab, deshalb steht es hier statt in einer Fußnote):

| Kombination | Verhalten |
|---|---|
| `--paginate` allein | Ein zusammengeführtes JSON-Array der **Items** (§5). `gh` gibt stattdessen die Seiten-Dokumente aus; unsere Antworten sind aber durchweg Objekte mit einem Items-Feld, ein reines Aneinanderreihen wäre unbrauchbar |
| `--paginate --slurp` | Array der **vollständigen Seitenobjekte** — für Fälle, in denen Metadaten wie `total` gebraucht werden. Bei Adapter 0 ist das Seitenobjekt der Array selbst, das Ergebnis also ein Array von Arrays ohne Metadaten. Bei den Adaptern 0 und 1 kann die letzte Seite regelmäßig **leer** sein (§5, exakt volle vorletzte Seite) — sie erscheint im `--slurp`-Ergebnis mit |
| `--paginate --jq` / `--template` | Der Filter läuft auf dem **fertigen** Array. Streaming entfällt für diese Kombination, weil `jq` eine geschlossene Eingabe braucht; bei mehr als `--max-pages` Seiten greift ohnehin das Limit |
| `--paginate -i` | **Usage-Fehler, Exit 1.** Header-Blöcke zwischen Array-Elementen wären kein gültiges JSON und würden die Parsbarkeits-Garantie aus §5 brechen |
| `--slurp` **ohne** `--paginate` | **Usage-Fehler, Exit 1** — wie bei `gh`. Ohne Paginierung gibt es nur eine Seite, ein Array darum wäre bedeutungslos |

Der Pfad ist immer der vollständige API-Pfad:

```bash
atl api jira /rest/api/3/myself
atl api jira -X POST /rest/api/3/search/jql -F jql='project = ABC' -F maxResults=50 \
             -F 'fields[]=summary' -F 'fields[]=status' -F 'fields[]=assignee'
atl api confluence /wiki/api/v2/spaces --paginate --jq '.[].key'
atl api bitbucket /2.0/repositories/{workspace} --paginate
```

Das explizite `fields` im Jira-Beispiel ist Absicht: `/rest/api/3/search/jql` liefert
ohne Feldliste möglicherweise nur IDs (V-7). `atl jira issue list` sendet deshalb immer
ein explizites Feld-Set.

### 3.3 Ausgabeverhalten

- **Format richtet sich nach stdout, Dekoration nach stderr.** Ist stdout ein TTY:
  Tabelle, Farben (respektiert `NO_COLOR`), Pager. Ist stdout eine Pipe: JSON, keine
  Farben, keine Fortschrittsanzeigen — **auch dann** erscheinen Warnungen und die
  Ziel-Site-Zeile weiter auf stderr, solange stderr ein TTY ist. Genau das ist der
  gewünschte Fall „Skript liest JSON, Mensch sieht die Warnung".
- **`atl api` gibt immer JSON aus**, unabhängig vom TTY — am Terminal eingerückt und
  durch den Pager, in einer Pipe kompakt. Der Tabellen-Renderer gilt ausschließlich für
  die Convenience-Commands aus §3.1. Alles andere wäre nicht darstellbar: `atl api`
  liefert beliebige Antwortobjekte, für die es kein sinnvolles Spaltenschema gibt, und
  eine Tabelle am TTY gegen JSON in der Pipe hieße, dass derselbe Aufruf je nach Kontext
  verschiedene *Daten* liefert. `gh api` verhält sich genauso.
- **Der Pager verändert den Exit-Code nie.** Sein Rückgabewert wird verworfen; `atl` gibt
  seinen eigenen zurück. Der Pager entfällt, wenn stdout kein TTY ist oder eines von
  `--json`, `--jq`, `--template` gesetzt ist.
- `--json` erzwingt JSON auch am TTY; `--jq`/`--template` transformieren.
- **Warnungen und Diagnostik gehen immer auf stderr**, damit stdout maschinenlesbar bleibt.
- **Vor jeder schreibenden Operation** schreibt `atl` eine Zeile auf stderr, die Kontext
  und Ziel-Site nennt (`→ context "prod-b" · site acme.atlassian.net`). Gegenmaßnahme
  gegen den Falsche-Site-Unfall (§4.2).

  **Diese Zeile ist von der TTY-Regel ausgenommen und erscheint immer.** Sie an ein
  Terminal auf stderr zu koppeln würde sie ausgerechnet dann unterdrücken, wenn stderr in
  eine Logdatei läuft — also im unbeaufsichtigten Lauf, wo ein Schreibzugriff auf die
  falsche Instanz am teuersten ist und das Log der einzige Nachweis bleibt. Farbe und
  Fortschritt richten sich weiter nach stderr; diese eine Zeile nicht.

  Diese Warnung hängt an der **effektiven** HTTP-Methode, nicht am `-X`-Flag. Grund:
  `gh` schaltet beim Anhängen von Parametern implizit auf POST um — wörtlich „Adding
  parameters via `-F/--field` automatically switches the request method to POST"
  (<https://cli.github.com/manual/gh_api>). `atl api jira /rest/api/3/issue -F fields=…`
  ist also ein POST **ohne** `-X`, und genau dieser Aufruf darf die Warnung nicht
  verpassen.

### 3.4 Exit-Codes (an `gh` ausgerichtet)

| Code | Bedeutung |
|---|---|
| 0 | Erfolg |
| 1 | Allgemeiner Fehler: Usage-Fehler, HTTP 4xx/5xx nach Normalisierung, Lock-Timeout, Loop-Guard, unlesbare/zu neue Config, Default-Seitenlimit erreicht |
| 2 | **Abbruch durch den Nutzer** (Ctrl-C, abgebrochener Browser-Flow, verneinter Prompt) |
| 4 | Authentifizierung: fehlend, ungültig oder abgelaufen |

Code 2 bedeutet bei `gh` Nutzer-Abbruch (`cmdutil.CancelError`), nicht Usage-Fehler
(<https://cli.github.com/manual/gh_help_exit-codes>). Wir übernehmen die gh-Semantik
unverändert, weil Skripte und Agents darauf trainiert sind.

**Exit 4 ist ausschließlich für Authentifizierung reserviert.** Insbesondere ist ein
Lock-Timeout (§4.6) **Exit 1** — sonst startet ein Skript mit
`if [ $? -eq 4 ]; then atl login; fi` einen Browser-Flow für eine vorübergehende
Sperrenkollision.

**401 und 403 werden allein aus dem Statuscode auf Exit 4 abgebildet**, niemals erst
nach erfolgreichem Body-Parsing — sonst verschluckt die leere Bitbucket-401-Antwort
(§2.4 Form 4) oder die HTML-Antwort (Form 7) die Auth-Erkennung.

### 3.5 Login-Erlebnis und Ablauf-Handling

- **Der Modus wird explizit gewählt, nicht erfragt.** `atl login` nimmt einen API-Token;
  `atl login --oauth` startet den Browser-Flow. Eine Rückfrage „OAuth oder Token?" wäre die
  erste Zeile jedes interaktiven Logins und würde den bestehenden Prompt-Ablauf brechen —
  ein Flag ist ehrlicher und testbar. Die Empfehlung, interaktiv OAuth zu nehmen (wegen
  des Auto-Refresh und damit des seltensten Wiederanmeldens), steht im Hilfetext, nicht im
  Verhalten. API-Token bleibt der Weg für headless/CI und der empfohlene Default für
  Bitbucket.
- **Zwei getrennte OAuth-Registrierungen**, weil es zwei Systeme sind (§2.1):
  Jira/Confluence über eine 3LO-App in der Developer Console; Bitbucket über einen
  OAuth-Consumer in den Workspace-Einstellungen. `atl auth login` führt durch den
  jeweils passenden Weg und benennt ihn explizit.
- Beides ist **Bring-Your-Own-App**: Client-ID und Secret kommen vom Nutzer. Grund: ohne
  PKCE und Device Flow dürfte ein öffentlich verteiltes Binary kein Client-Secret
  mitliefern (V-6).
- **Ablaufwarnung, je Credential-Art mit echter Datenquelle:**
  - *API-Token:* `atl login` **fragt die gewählte Gültigkeit ab** (1–365 Tage) und legt
    das errechnete Datum als *selbstberichtet* im Kontext ab. Warnung ab 14 Tagen vorher.
    Ohne Angabe gibt es keine Warnung — lieber keine als eine erfundene.
  - *Atlassian 3LO:* es existiert **kein Ablaufdatum**, nur ein gleitendes Fenster, und
    eine zuverlässige Warnung ist strukturell unmöglich: Das Fenster läuft nur, solange
    `atl` **nicht** benutzt wird — aber warnen kann `atl` nur bei einer Benutzung, und
    dieselbe Benutzung setzt den Zähler zurück. Wer nach 76 Tagen etwas tut, braucht die
    Warnung nicht; wer 90 Tage pausiert, sieht sie nie.
    Deshalb: Der Kontext speichert den Zeitpunkt des letzten Refresh-Token-Tauschs, und
    `atl auth status` zeigt ihn samt errechnetem Verfallsdatum immer an. Zusätzlich
    erscheint ab Tag 60 bei jedem Aufruf ein stderr-Hinweis — sein Zweck ist Gewöhnung,
    nicht ein Schwellwert. Als Sicherheitsnetz wird der Verlust des Grants sauber
    behandelt (Exit 4 mit Re-Login-Anleitung), statt ihn verhindern zu wollen.
  - *Bitbucket-OAuth:* Access-Token 2 h, Refresh im Hintergrund; keine Nutzerwarnung.
- `atl login --renew` übernimmt alles aus dem bestehenden Kontext; es bleibt nur der
  Browser-Klick bzw. das Einfügen des neuen Tokens.
- Ein 401/403 mit abgelaufenem Credential erzeugt **keine** rohe Atlassian-Meldung,
  sondern den nächsten Schritt inklusive URL, plus Exit 4.

**Realistische Erwartung:** Mindestens **einmal jährlich** ist eine manuelle
Neuanmeldung nötig (API-Token: hartes 365-Tage-Limit; 3LO: rollierendes 90-Tage-Fenster).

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
`internal/transport`. Diese Invariante gilt ausdrücklich **nicht prozessübergreifend**;
dafür sorgt der Lock in §4.6.

Convenience-Commands rufen `internal/api` auf und implementieren nichts parallel:
`atl jira issue list` baut denselben Request wie
`atl api jira -X POST /rest/api/3/search/jql`.

### 4.2 Kontext-Modell

Eine Config-Datei (`%APPDATA%\atl\config.yml` bzw. `~/.config/atl/config.yml`) mit
mehreren benannten Kontexten. Ein Kontext enthält:

**Kanonisches Dateiformat** — verbindlich, damit nicht zwei Implementierungen
inkompatible Dateien schreiben. `version` und `current-context` stehen auf
Dokumentebene, `contexts` ist eine **Map** mit dem Kontextnamen als Schlüssel:

```yaml
version: 1
current-context: acme
contexts:
  acme:
    site: acme.atlassian.net          # entfällt bei reinen Bitbucket-Kontexten
    cloud_id: 11223344-a1b2-3b33-c444-def123456789
    bitbucket_workspace: acme-dev
    email: viktor@example.com
    products:
      jira:
        credential_kind: atlassian-oauth
        oauth:
          client_id: 7Xy…              # das Secret liegt im Keyring, §4.4
          scopes: [read:jira-work, write:jira-work, offline_access]
        access_token_expires_at: 2026-08-09T11:42:00Z
        last_rotation_at: 2026-08-09T10:42:00Z
      bitbucket:
        credential_kind: api-token
        token_expires_at: 2027-06-30    # selbstberichtet, §3.5
    credential_exec:                    # optional, §4.3
      command: /usr/local/bin/atl-cred
      args: [--product, jira]
      timeout: 10s
```

| Feld | Zweck |
|---|---|
| `version` | **Pflicht, auf Dokumentebene.** Schema-Version, siehe unten |
| `current-context` | **Auf Dokumentebene.** Name des aktiven Kontexts |
| Kontextname (Map-Schlüssel) | beschränkt auf `[A-Za-z0-9_-]` — er ist Bestandteil der Keyring-Schlüssel (§4.4) und darf dort nicht mit dem `:`-Trenner kollidieren |
| `site` | Site-Host (`acme.atlassian.net` oder Custom Domain). **Optional** — ein reiner Bitbucket-Kontext hat keinen |
| `cloud_id` | gecacht, siehe unten |
| `bitbucket_workspace` | eigenes Feld, weil `accessible-resources` keine Bitbucket-Workspaces liefert (§2.1) und Bitbucket kein cloudId-Konzept hat |
| `email` | Basic-Auth-Benutzer für API-Token (§4.3) |
| `products.{jira,confluence,bitbucket}.credential_kind` | Credential-**Art** je Produkt: `api-token`, `atlassian-oauth` oder `bitbucket-oauth`. Ein Kontext darf Jira per 3LO und Bitbucket per API-Token bedienen. **`exec` ist kein Wert dieses Feldes** — siehe unten |
| `products.*.token_base` | **Nur bei `api-token`:** Ergebnis des Probes aus §4.3 — `site` oder `gateway`. Zwei verschiedene Achsen: `credential_kind` sagt, *womit* authentifiziert wird, `token_base`, *wogegen*. Frühere Fassungen vermischten beides, indem sie `classic-token`/`scoped-token` als Credential-Art führten |
| `products.*.oauth.client_id`, `products.*.oauth.scopes` | für `--renew` und den Refresh-Pfad |
| `products.*.access_token_expires_at` | Cache-Steuerung (§4.4) |
| `products.*.token_expires_at` | selbstberichtetes API-Token-Ablaufdatum |
| `products.*.last_rotation_at` | Zeitpunkt des letzten Refresh-Tauschs |
| `store` | `keyring` (Default), `file` oder `insecure` — **wo die Credentials dieses Kontexts liegen**. Kein Geheimnis, sondern ein Zeiger. Ohne dieses Feld müsste ein Nutzer nach `atl login --store file` bei **jedem** späteren Aufruf `ATL_STORE=file` setzen, und ein vergessenes Setzen sähe aus wie „nicht angemeldet". `--store`/`ATL_STORE` überschreiben es pro Aufruf |
| `credential_exec` | optional, siehe §4.7 |

**Niemals ein Secret** — weder Token noch `client_secret` (der liegt im Keyring, §4.4).

**Dateihandhabung.** `config.yml` bekommt `0600` bzw. Owner-only-ACL — nicht wegen der
Secrets, sondern weil `credential_exec` ein Codeausführungspfad ist (§4.7). Geschrieben
wird **atomar** (temp + rename) unter demselben Lock wie §4.6. Beim Zurückschreiben
werden **unbekannte Schlüssel erhalten**, damit ein älteres `atl` die Felder eines
neueren nicht wegwirft. Eine höhere `version` als die eigene führt zum Abbruch mit
Meldung (Exit 1), nicht zu einer Rate-Migration. Eine nicht parsbare Config ergibt Exit 1
mit Pfadangabe, niemals einen Panic.

**cloudId-Beschaffung — mit Fehlerzweig, nicht als Selbstverständlichkeit.** Bei
Token-Auth über `GET {site}/_edge/tenant_info`; das funktioniert ohne Credentials (§2.1)
und ist damit schon beim allerersten `atl login` verfügbar. Der Endpoint ist aber nur an
**einem** Host verifiziert (V-8), und benachbarte Atlassian-Hosts antworten darauf mit
404 oder mit einem 302 auf `id.atlassian.com`.

Deshalb gilt: Antwortet `tenant_info` nicht mit `200` und `application/json`, ist das ein
**eigener Fehlerfall mit eigener Meldung** — kein Auth-Fehler und keine Weiterleitung, der
gefolgt wird. Die Meldung nennt `--cloud-id` als manuellen Ausweg. Bei 3LO ist
`accessible-resources` der Zweitweg, der zugleich die Site-Auswahl speist.
`atl context refresh-cloudid` löst neu auf; §6 verweist bei Gateway-404 auf dieses
Kommando.

**Bindung von Credential an Site.** Kontext: `--context` > `ATL_CONTEXT` >
`current-context`. Für Credentials zusätzlich `ATL_TOKEN` / `ATL_JIRA_TOKEN` etc.

Es gilt **eine** Regel, und sie gilt unabhängig davon, ob der Kontext per Flag, per
`ATL_CONTEXT` oder aus der Datei kommt: Ein ENV-Token gilt **nur** für den aufgelösten
Kontext und dessen Site. Ist zusätzlich `ATL_SITE` gesetzt und widerspricht der Site des
Kontexts, bricht `atl` mit Exit 1 ab. `ATL_SITE` ist optional — die frühere Sonderregel
„`--context` plus `ATL_TOKEN` ohne `ATL_SITE` ist ein Fehler" entfällt: sie war über
`ATL_CONTEXT` umgehbar und brach das normale CI-Muster.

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

Vier Implementierungen: **APIToken** (Basic, `email:token`), **AtlassianOAuth**
(3LO-Bearer für Jira/Confluence, Rotation mit 10-Minuten-Leeway), **BitbucketOAuth**
(eigener Consumer, eigene Endpoints, 2-h-Access-Token), **Exec** (führt ein
konfiguriertes Kommando aus und liest den Token von dessen stdout — Anschlusspunkt für
Vault, TPM oder einen späteren Broker).

**`credential_exec` ist eine Quelle, keine Credential-Art.** Frühere Fassungen führten
`exec` als vierten Wert von `credential_kind` — ein Widerspruch in sich, denn das
Auth-Schema kommt laut der Regel unten aus genau diesem Feld, und „exec" beantwortet die
Frage nach Basic oder Bearer nicht. Richtig ist: `credential_kind` bleibt `api-token` oder
eine OAuth-Art und bestimmt das Schema; ein gesetztes `credential_exec` ersetzt nur den
**Bezugsweg** des Tokens — statt aus dem Store kommt er aus dem Kommando. Ein
Vault-gestützter API-Token ist damit `credential_kind: api-token` **plus**
`credential_exec` und wird als Basic mit der E-Mail des Kontexts gesendet.

**Exec-Vertrag, vollständig festgelegt** — sonst erfindet ihn jede Task neu und jede
spätere Korrektur ist ein Bruch:

```yaml
credential_exec:
  command: /usr/local/bin/atl-cred      # Pflicht, absoluter Pfad
  args: ["--product", "jira"]           # optional
  env: { VAULT_ADDR: "https://…" }      # optional, ergänzt die geerbte Umgebung
  timeout: 10s                          # optional, Default 10s
```

- **stdout** liefert den **nackten Token**, abschließender Whitespace wird abgeschnitten.
  Kein JSON, keine Ablaufangabe — die Ablaufsteuerung bleibt beim Aufrufer.
- **Das Auth-Schema kommt aus `products.*.credential_kind`**, nicht aus der Ausgabe:
  Basic mit `email` bei `api-token`, Bearer bei den OAuth-Arten. Derselbe Token wird bei
  Bitbucket also Basic, bei 3LO Bearer verwendet.
- **Caching nur prozesslokal.** Der Token wandert nie in Keyring oder Config, umgeht damit
  §4.4 und §4.6 vollständig — es gibt nichts zu rotieren und nichts zu sperren.
- **stderr des Kindprozesses läuft durch die Redaction** aus §4.5, bevor es weitergereicht
  wird. Ohne diese Regel wäre der Exec-Pfad ein Loch in der Redaction-Garantie.
- **Exit-Codes:** Kommando bricht ab, liefert leeren stdout oder überschreitet den Timeout
  → **Exit 4** (Credential nicht beschaffbar). Fehlkonfiguration wie ein nicht
  existierendes Kommando → Exit 1.
- **Rechteprüfung vor Ausführung:** Ist `config.yml` oder ihr Verzeichnis gruppen- oder
  weltschreibbar, oder gehört eines von beiden einem anderen Nutzer, wird die Ausführung
  **verweigert** (Exit 1). Geprüft wird per `Lstat`, damit ein Symlink den Weg nicht
  öffnet. `credential_exec` ist ein Codeausführungspfad; wer die Datei **oder ihr
  Verzeichnis** schreiben kann, wählt sonst das Kommando, das als du läuft.

  **Bekannte Einschränkung: `credential_exec` ist unter Windows derzeit nicht benutzbar.**
  Dort synthetisiert `os.Stat` für jede nicht schreibgeschützte Datei den Modus `0666`,
  eine Bit-Prüfung wäre also kein Urteil, sondern ein Zufall. Bis die ACL-Prüfung aus §4.4
  implementiert ist, verweigert `atl` den Exec-Pfad unter Windows **ausdrücklich** und
  nennt den Grund — lieber eine benannte Lücke als eine Sicherheitszusage, die nicht hält.
  Damit gilt die Zusage „gehärtet auf Windows und Linux" aus §1 für alle Pfade **außer**
  diesem.

**Credential-Art-Erkennung (klassisch vs. scoped) — je Produkt, gegen dessen eigenen
Endpoint.** Der Probe läuft **nur für Produkte, die im Kontext konfiguriert sind**, und
**nur** für Jira und Confluence:

| Produkt | Probe-Endpoint |
|---|---|
| Jira | `GET /rest/api/3/myself` |
| Confluence | `GET /wiki/api/v2/spaces?limit=1` |
| Bitbucket | **kein Probe** |

Bitbucket ist ausgenommen, weil dort die Base für beide Token-Arten dieselbe ist
(`api.bitbucket.org`, §2.2). Ein Produkt gegen den Endpoint eines *anderen* zu proben
wäre derselbe Fehler in Grün: Ein scoped Token mit ausschließlich
`read:page:confluence` bekäme auf `/rest/api/3/myself` ein 403 und `atl login` würde mit
Exit 4 aussteigen, obwohl das Credential für seinen Zweck völlig gültig ist.

Das Ergebnis wird **pro Produkt** gespeichert (§4.2), nicht pro Kontext.

Der Probe läuft **nur bei `credential_kind: api-token`**. Bei den OAuth-Arten ist die Base
immer das Gateway (§2.2), eine Klassifikation also gegenstandslos.

Die cloudId liegt dank `_edge/tenant_info` bzw. `--cloud-id` vor, also sind beide
Kandidaten-Basen konstruierbar. **Der Probe-Endpoint des jeweiligen Produkts** aus der
Tabelle oben wird gegen beide Basen versucht; die erste **2xx**-Antwort gewinnt.

- Beide Basen antworten nicht-2xx → **Auth-Fehler, Exit 4**. Es wird *nichts*
  klassifiziert und *nichts* persistiert. Sonst würde ein vertipptes E-Mail-Feld
  dauerhaft als „scoped" eingefroren und jeder Folgeaufruf liefe in den Gateway-404.
- 403 ist ein eigener Ausgang: erreichbar, aber Scopes fehlen — **Exit 4**, jedoch mit
  einer Meldung, die von „Credential ungültig" klar unterscheidbar ist, und ohne
  Klassifikation.
- Die Klassifikation wird bei der nächsten Auth-Störung **neu bewertet**, nicht auf
  Lebenszeit festgeschrieben.

### 4.4 Credential-Speicherung und Access-Token-Cache

Im Keyring liegen **drei getrennte Einträge pro Kontext und Produkt**:

| Eintrag | Inhalt | Lebensdauer |
|---|---|---|
| `atl:{context}:{product}:refresh` | Refresh-Token bzw. API-Token, nackt | bis zur Rotation |
| `atl:{context}:{product}:access` | Access-Token, nackt | bis `access_token_expires_at` |
| `atl:{context}:{product}:client-secret` | OAuth-Client-Secret (3LO bzw. Bitbucket-Consumer), nackt | bis zum Widerruf |

**Ausnahme für OAuth: der Schlüssel ist grant-bezogen, nicht produktbezogen.**
Ein 3LO-Grant gilt für den Nutzer und die App, nicht für ein Produkt — die Scopes eines
Grants spannen Jira und Confluence gemeinsam. Läge dasselbe Refresh-Token unter zwei
Produktschlüsseln, würde die Rotation nur einen davon aktualisieren, und der nächste
Aufruf über das andere Produkt löste ein bereits deaktiviertes Token ein. Außerhalb des
10-Minuten-Leeway wertet Atlassian das als Kompromittierung und **entzieht den gesamten
Grant** (§4.6). OAuth-Credentials liegen deshalb unter

```
atl:{context}:oauth:{client-id-fingerprint}:{refresh|access|client-secret}
```

Der Fingerprint trennt zwei verschiedene Apps im selben Kontext; Produkte, die sich einen
Grant teilen, teilen sich damit automatisch **einen** Schlüssel. API-Token bleiben
produktbezogen wie oben — dort ist ein Credential pro Produkt die Realität.

*Belegt statt vermutet:* Der Fehler wurde am echten Rotationspfad reproduziert — nach der
ersten Jira-Rotation lieferte Confluence `invalid_grant: Unknown or invalid refresh token`.

Der dritte Eintrag ist nicht optional: Der Token-Exchange verlangt `client_secret`
zwingend (§2.1), also braucht **jeder** Refresh nach Ablauf des Access-Tokens Zugriff
darauf. Läge es nur im Speicher des Login-Prozesses, wäre jeder nicht-interaktive Aufruf
nach einer Stunde tot. Die Client-**ID** ist kein Geheimnis und steht in der Config.

Der Kontextname wird auf `[A-Za-z0-9_-]` beschränkt (§4.2), damit der `:`-Trenner der
Schlüssel eindeutig bleibt.

**Anforderung an das Keyring-Paket:** Es muss Einträge unter dem Präfix `atl:`
**auflisten** können — sonst sind die Waisen-Erkennung in `atl auth status` und
`atl context delete --orphans` (§4.4b) nicht implementierbar. Das schränkt die
Bibliothekswahl aus §8 ein und ist deshalb bei der Auswahl zu prüfen, nicht mitten im
Bau zu entdecken. Zugehörige Ablaufzeitpunkte stehen in der Config, nicht im
Blob (§2.5) — und die V-1-Messung muss **alle drei** Einträge gegen das 2560-Byte-Limit
prüfen.

**Das Access-Token wird wiederverwendet, bis es abgelaufen ist** (abzüglich 60 Sekunden
Skew). Nur dann wird der Rotationspfad aus §4.6 betreten. Ohne diesen Cache müsste jeder
einzelne `atl`-Aufruf das rotierende Refresh-Token einlösen: 50 Aufrufe in einer Schleife
wären 50 Rotationen, jede ein zusätzlicher Roundtrip zu `auth.atlassian.com`, jede ein
Fenster, in dem ein Absturz zwischen Tausch und Rückschreiben das einzige gültige
Refresh-Token vernichtet.

*Sonderfall:* Übersteigt ein Access-Token das 2560-Byte-Limit (V-1), wird es **nur im
Prozessspeicher** gehalten. Das ist funktional korrekt, kostet aber pro Aufruf eine
Rotation — die Messung in V-1 entscheidet, ob dieser Fall überhaupt eintritt.

**Kein stiller Fallback.** Fehlt der Keyring oder lehnt er den Blob ab
(`ErrSetDataTooBig` bzw. `ERROR_INVALID_PARAMETER` aus `CredWrite`), **bricht `atl login`
mit Exit 1 ab** und nennt die beiden Auswege: `--store file` oder `--store insecure`. Es
gibt **keinen** automatischen Wechsel in den Datei-Store, auch keinen „lauten".

**Store-Wahl und Passphrase sind vom Token-Eingabekanal getrennt.** `--token-stdin`
beschreibt, *woher der Token kommt*, `--store`, *wohin er geht* — beides zu vermischen
machte den sicheren Weg headless unbenutzbar, weil stdin dann bereits vom Token belegt
ist und für die Argon2id-Passphrase kein Kanal übrig bleibt. Die Passphrase kommt daher
aus `ATL_STORE_PASSPHRASE` oder `--passphrase-file`, niemals aus Argv. Damit funktioniert
auf einer headless CI-Box ohne D-Bus:

```bash
ATL_STORE_PASSPHRASE="$PASS" printf '%s' "$TOKEN" | atl login --token-stdin --store file
```

*Begründung für die Härte:* `gh` fällt still auf Plaintext zurück
und schickt in einem Fall bei Keychain-Fehlern sogar unauthentifizierte Requests
(<https://github.com/cli/cli/issues/10108>, <https://github.com/cli/cli/issues/8954>,
<https://github.com/cli/cli/issues/13317>).

**Fallback-Datei** nur mit Passphrase-Ableitung (Argon2id → AES-256-GCM). Dateirechte
`0600` (Linux) bzw. Owner-only-ACL (Windows).

### 4.4b Lebenszyklus: erster Start, Logout, Kontext löschen

**Erster Start ohne Config.** Kommandos, die **Netzwerkzugriff mit Credentials** brauchen,
brechen mit Exit 4 und einem Satz ab, der `atl login` nennt. Ausgenommen sind neben
`login`, `version`, `completion` und `--help` ausdrücklich auch **`atl config …`,
`atl context …` und `atl auth status`** — sie arbeiten auf der Config selbst und müssen
auf einer frischen Maschine funktionieren. `atl context list` liefert dort eine leere
Liste mit Exit 0, nicht einen Auth-Fehler; `atl context create --cloud-id …` legt einen
Kontext an, denn genau dafür existiert das Flag (§4.2, wenn `tenant_info` scheitert).

**Ausgenommen heißt „läuft ohne Login", nicht „meldet Erfolg".** `atl auth status` darf
auf einer frischen Maschine nicht mit Exit 4 abbrechen und nicht nach einem Login
verlangen — es beantwortet die Frage, und die Antwort „niemand angemeldet" ist **Exit 1**,
wie bei `gh`. Damit funktioniert `if atl auth status; then …` so, wie Skripte und Agents
es von `gh` kennen. Exit 0 gilt, sobald mindestens ein Kontext ein nutzbares Credential
hat.

`atl login` legt die
Config an und erzeugt einen Kontext, dessen Name aus dem Site-Host abgeleitet wird
(`acme.atlassian.net` → `acme`), per `--context` überschreibbar; er wird zugleich
`current-context`.

**`atl logout`** löscht **alle drei** Keyring-Einträge des Kontexts für alle Produkte —
ausdrücklich auch das gecachte Access-Token. Täte es das nicht, bliebe der Nutzer nach
dem „Logout" bis zu zwei Stunden weiter angemeldet, weil §4.4 das Access-Token bis
`access_token_expires_at` verwendet. Die Kontextzeile in der Config bleibt erhalten,
damit `atl login --renew` weiter funktioniert; `--purge` entfernt sie mit.

**Nicht-Ziel, explizit benannt:** `atl logout` widerruft den OAuth-Grant bei Atlassian
bzw. Bitbucket **nicht**. Das geht nur in der jeweiligen Weboberfläche, und die Meldung
sagt das mit URL.

**`atl context rename`** benennt nicht nur die Config-Zeile um, sondern schreibt die
Keyring-Einträge unter dem Lock aus §4.6 um: kopieren → verifizieren → alten Schlüssel
löschen. Ohne diesen Schritt wäre ein Rename ein stiller Logout mit drei unerreichbaren
Secrets pro Produkt, weil der Kontextname Bestandteil des Schlüssels ist (§4.4).

**`atl context delete`** räumt die Keyring-Einträge mit ab. Wer stattdessen eine
Kontextzeile von Hand aus der YAML entfernt, hinterlässt verwaiste Einträge; `atl auth
status` weist auf gefundene Waisen hin und `atl context delete --orphans` entfernt sie.

### 4.5 Transport-Härtung

- TLS-Minimum 1.2; kein Schalter, der die Zertifikatsprüfung abschaltet.
- **Zwei Klassen von Hosts, unterschiedlich behandelt:**
  1. **Konfigurierte Hosts** — der Site-Host des aktiven Kontexts. Er ist erlaubt, weil
     der Nutzer ihn selbst eingetragen hat. Das ist notwendig, weil Atlassian **Custom
     Domains** allgemein verfügbar gemacht hat (z. B. `go.jira.acme.com` statt
     `acme.atlassian.net`,
     <https://community.atlassian.com/forums/Jira-articles/Custom-domains-for-Jira-and-Confluence/ba-p/2729259>)
     — eine reine Suffixregel auf `.atlassian.net` würde Enterprise-Nutzer komplett
     aussperren.
  2. **Antwort-gelieferte Hosts** — alles, was aus Pagination-URLs oder Redirects kommt.
     Hier gilt die feste Allowlist: `api.atlassian.com`, `auth.atlassian.com`,
     `api.bitbucket.org`, `bitbucket.org`, der konfigurierte Site-Host, sowie Hosts, die
     auf `.atlassian.net` enden und **genau ein** zusätzliches Label tragen.
     `id.atlassian.com` steht bewusst **nicht** darauf: Ein Redirect dorthin bedeutet
     „nicht angemeldet, hier ist die Login-Seite" und wird als Auth-Fehler behandelt,
     nicht verfolgt (§4.2, `tenant_info`).
- **Matching-Algorithmus:** Hostname lowercase-normalisiert und IDNA-kodiert, danach
  exakte Gleichheit oder die genannte Suffixregel. `evil.atlassian.net.attacker.com` und
  `a.b.atlassian.net` fallen durch.
- **Redirect-Policy:** Authorization-Header wird beim Host-Wechsel verworfen. Ein
  Redirect auf einen Host außerhalb der Allowlist ist nur erlaubt, wenn er die Antwort auf
  einen **authentifizierten** Request ist und der Authorization-Header fällt
  (Download-Umleitungen auf Media-Hosts, V-4). **Unauthentifizierte Requests folgen
  überhaupt keinem Redirect** — sonst wäre die Ausnahme trivial erfüllt und der
  `tenant_info`-Aufruf (§4.2) landete auf der Login-Seite von `id.atlassian.com`, statt
  den dort vorgeschriebenen eigenen Fehlerfall auszulösen.
- Timeouts (Connect/Response/Gesamt), begrenztes Retry mit exponentiellem Backoff für
  429/5xx, `Retry-After` wird respektiert (auch in HTTP-Date-Form, mit Obergrenze).
- **Redaction** im Transport-Layer: Tokens werden in jeder Ausgabe inklusive
  Fehlermeldungen und Panics maskiert.

### 4.6 Nebenläufigkeit: Refresh-Token-Rotation

Rotierende Refresh-Tokens vertragen keine parallele Einlösung. Zwei gleichzeitige
`atl`-Aufrufe würden dasselbe Refresh-Token einlösen; innerhalb des 10-Minuten-Leeway
gewinnt der letzte Schreiber, außerhalb wertet Atlassian die Wiederverwendung als
Kompromittierung und **entzieht den gesamten Grant**.

Deshalb: **Cross-Process-Lock** (Dateilock im Config-Verzeichnis, benannter Mutex unter
Windows) um die Sequenz *lesen → tauschen → zurückschreiben*. Nach dem Erwerb des Locks
wird der Store **erneut gelesen** — meist hat der andere Prozess den Refresh schon
erledigt und der eigene Tausch entfällt. Ist der Lock belegt, wird mit Timeout gewartet;
läuft der ab, **Exit 1** (nicht 4, siehe §3.4) mit klarer Meldung.

Dieser Pfad wird nur betreten, wenn das gecachte Access-Token abgelaufen ist (§4.4).

**Signale werden über das kritische Fenster hinweg aufgeschoben.** Zwischen dem
Token-Tausch und dem Zurückschreiben liegt genau die Lücke, in der ein Abbruch das
einzige gültige Refresh-Token vernichtet. `atl` verzögert SIGINT und SIGTERM deshalb bis
nach dem Persistieren und meldet das auf stderr; ein **zweites** Signal bricht sofort ab.
Restrisiko bleibt ein `SIGKILL` oder Stromausfall — dagegen hilft nur Atlassians
10-Minuten-Leeway (§2.1), der einen erneuten Versuch mit dem alten Token in diesem
Zeitraum noch akzeptiert. Das ist ein Sicherheitsnetz, keine Garantie, und steht hier,
damit es niemand für eine hält.

### 4.7 Agent-Hygiene (explizite Anforderung)

- **`atl auth token` existiert nicht** — bewusste Abweichung von `gh`.
- Kein Debug-/Verbose-Flag zeigt jemals den `Authorization`-Header.
- **stdin schlägt ENV.** `--token-stdin` ist der dokumentierte Standardweg für
  nicht-interaktives Login. Ein Token in `ATL_TOKEN` wird an *jeden* Kindprozess vererbt
  und ist unter Linux über `/proc/<pid>/environ` vom selben User lesbar — dieselbe
  Bedrohungsklasse, die wir bei argv zu Recht vermeiden. ENV bleibt für CI-Runner
  dokumentiert, die nichts anderes können, mit diesem Preis daneben.
- Secrets werden **nie** als Argv übergeben.
- Empfohlenes Muster: ein **eigener Kontext für Agents** mit eng gescoptem, kurzlebigem
  Token; der persönliche Kontext bleibt davon getrennt.
- **Ehrliche Grenze, die dokumentiert wird:** Läuft ein Agent als derselbe OS-User, kann
  keine Userland-Maßnahme ihn dauerhaft vom Keyring aussperren. `atl` verhindert das
  versehentliche Leaken und die Weiterverwendung, nicht den gezielten Zugriff eines
  gleichberechtigten Prozesses. Wer mehr braucht, nimmt `credential-exec` mit einem
  Broker unter eigenem OS-User.

### 4.8 Bewusst offen gelassen

Der schmale `Authenticator` plus `Exec`-Implementierung ist die Sollbruchstelle für einen
späteren Credential-Broker im ssh-agent-Stil. Nicht Teil von v1, aber sein Einbau wäre
eine zusätzliche Implementierung, kein Umbau.

---

## 5. Pagination-Adapter

Die nächste Seite ist **nicht immer eine URL** — bei Jiras POST-Suchpfad ist sie derselbe
Endpoint mit geändertem Request-Body:

```go
type NextRequest struct {
    Method string
    URL    string          // bereits absolut, per Base-Konkatenation (§2.2)
    Body   json.RawMessage // nil bei GET
}

type Paginator interface {
    // Next liefert nil, wenn keine weitere Seite existiert.
    Next(resp *http.Response, body []byte) (next *NextRequest, items []json.RawMessage, err error)
}
```

**Fünf Adapter, ausgewählt am Response-Shape** (§2.3), nicht am Produkt:

**Erkannt wird am Seiten-Umschlag, nicht am Cursor.** Das ist der entscheidende Punkt: Ein
Cursor-Feld fehlt auch dann, wenn die erste Seite zugleich die letzte ist — live geprüft
2026-08-09 an `…/repositories/atlassian/aui/watchers?pagelen=100` (4 Treffer, Felder
`['page','pagelen','size','values']`, **kein** `next`). Wer am Cursor erkennt, hält jedes
einseitige und jedes leere Ergebnis für ein unbekanntes Format.

Die Erkennung wird **in dieser Reihenfolge** geprüft; die erste passende Regel gewinnt:

| # | Adapter | Erkennung am Umschlag | Nächste Seite | Items aus |
|---|---|---|---|---|
| 0 | Jira-Bare-Array | Antwortkörper ist ein **JSON-Array** statt eines Objekts | `startAt += Seitengröße` als Query-Parameter. Seitengröße = `maxResults` aus dem Request, ersatzweise `len(items)` der ersten Seite. Ende bei einer Seite mit **0 Elementen** oder mit **weniger** Elementen als die Seitengröße | der Array selbst |
| 1 | Jira-Offset | `startAt` **und** `maxResults` **und** `total` vorhanden | `startAt += maxResults`; Ende bei `isLast == true`, sonst bei einer **unvollen oder leeren Seite**. **Maßgeblich ist immer das `maxResults` aus dem Antwortkörper**, nie das angeforderte — siehe Server-Deckel unten. Fehlt das Feld auf einer Folgeseite, gilt in dieser Reihenfolge: Request-Wert, sonst das `maxResults` der **ersten** Seite — das existiert laut Erkennungsregel garantiert. `total` terminiert **nicht** | das Items-Feld nach der **Vier-Stufen-Regel** unten |
| 2 | Jira-Cursor | `issues` vorhanden **und** (`nextPageToken` **oder** `isLast`) | bei **POST** `/search/jql` Cursor in den **Body**, Methode und URL bleiben gleich; bei **GET** als Query-Parameter `nextPageToken` | `issues` |
| 3 | Confluence | `results` vorhanden | `Link`-Header `rel="next"`, sonst `_links.next`: wurzelabsoluter Verweis, **per Konkatenation** `base + ref` — ausdrücklich **nicht** `url.URL.ResolveReference`, das unter `…/ex/confluence/{cloudId}` das Präfix verschlucken würde (§2.2) | `results` |
| 4 | Bitbucket | `values` vorhanden **und** eines von `page`, `pagelen`, `size` | `next` (absolute URL) direkt, Host gegen Allowlist | `values` |

**Das Items-Feld des Offset-Adapters wird in vier Stufen bestimmt.** Eine reine Aufzählung
wäre falsch (jeder neue Endpoint kann einen neuen Namen einführen), reine Discovery
ebenfalls (mehrere Umschläge tragen belegt zwei Array-Felder):

1. **Kandidaten sammeln:** alle Felder vom Typ Array, unter Ausschluss der Metafelder
   `startAt`, `maxResults`, `total`, `isLast`, `nextPage`, `prev`, `next`, `self`.
2. **Genau ein Kandidat** → das ist das Items-Feld.
3. **Mehrere Kandidaten** → Tie-Break über die Vorzugsliste
   `values`, `results`, `issues`, `comments`, `worklogs`, `histories`, `dashboards`,
   `issueTypes`; der erste Treffer in dieser Reihenfolge gewinnt.
4. **Kein Kandidat, oder mehrere Kandidaten ohne Treffer in der Vorzugsliste** →
   `--paginate` bricht mit **Exit 1** ab, nennt die gefundenen Kandidaten und empfiehlt
   `--jq`. Raten wäre hier schlimmer als abbrechen.

Belegte Fälle, an denen sich die Stufen entscheiden (alle aus der Jira-Swagger-Spec, alle
**nicht** deprecated):

| Umschlag | Array-Felder | Ergebnis |
|---|---|---|
| `PageBeanProject` | `values` | Stufe 2 → `values` |
| `PageOfComments` / `PageOfWorklogs` / `PageOfChangelogs` / `PageOfDashboards` | `comments` / `worklogs` / `histories` / `dashboards` | Stufe 2 |
| `WorkflowSearchResponse` | `statuses`, **`values`** | Stufe 3 → `values`; `statuses` ist eine Nachschlagetabelle, kein Ergebnis |
| `PageOfCreateMetaIssueTypes` | `createMetaIssueType`, **`issueTypes`** | Stufe 3 → `issueTypes` |
| `PageOfCreateMetaIssueTypeWithField` | `fields`, **`results`** | Stufe 3 → `results` |
| `ExpandPrioritySchemePage` | keine | Stufe 4 → Exit 1 |

**Der Server deckelt `maxResults` — deshalb zählt nur der Antwortwert.** Jira begrenzt
`maxResults` endpointabhängig; die Swagger sagt für `/rest/api/3/project/search` wörtlich:
„Must be less than or equal to 100. If a value greater than 100 is provided, the
`maxResults` parameter will default to 100." Die Antwort **echot** den effektiven Wert.
Live geprüft 2026-08-09:

```bash
curl -s 'https://ecosystem.atlassian.net/rest/api/3/project/search?maxResults=500&startAt=0'
# → maxResults: 100, startAt: 0, isLast: true, len(values): 100   (angefordert: 500)
```

Würde die Terminierung gegen den **angeforderten** Wert prüfen, bräche
`atl api jira /rest/api/3/project/search -F maxResults=500 --paginate` auf einer Site mit
400 Projekten nach 100 Treffern ab — `100 < 500` sieht wie eine unvolle Seite aus. Beim
Offset wäre der Fehler spiegelbildlich: `startAt += 500` überspränge 400 Projekte.
**Adapter 0 ist die einzige Ausnahme**, weil ein nacktes Array kein `maxResults` zurückgibt
— dort bleibt nur der Request-Wert.

**Warum `total` nicht terminieren darf.** Die Jira-Swagger beschreibt `total` in drei
verschiedenen Bedeutungen — geprüft am 2026-08-09 gegen
`swagger-v3.v3.json`:

| Schema | `total.description` |
|---|---|
| `PageOfWorklogs`, `PageOfChangelogs` | „The number of results **on the page**." |
| `PageOfComments`, `PageBeanProject` | „The number of items returned." |
| `PageOfCreateMetaIssueTypes` | „The total number of items **in all pages**." |

Nähme man `total` als Gesamtzahl, bräche `/rest/api/3/issue/{id}/worklog --paginate` nach
Seite 1 ab, falls die erste Lesart zutrifft — genau die stille Kürzung, die §5 an anderer
Stelle ausschließt. Die Terminierung an der **unvollen Seite** ist gegen alle drei Lesarten
robust und braucht die Frage gar nicht zu beantworten. `total` wird nur noch als obere
Schranke mitgeführt — und die Warnung bei Überschreitung feuert **ausschließlich, wenn die
Antwort ein `isLast`-Feld trägt**. Nur in der `PageBean`-Familie ist `total` belegt die
Gesamtzahl (live: `maxResults=2` → `total: 100`, `isLast: false`). Ohne diese Einschränkung
wäre die Warnung auf genau den Endpoints garantiertes Rauschen, die die ganze Regel
begründen: Bei der Worklog-Lesart überschreitet **jeder** mehrseitige Lauf ab Seite 2 die
Schranke, und Nutzer lernen, die Meldung zu ignorieren.

*Zwei bewusst in Kauf genommene Nebenwirkungen:*

1. Ist die letzte Seite zufällig exakt voll, kostet das einen zusätzlichen Request, der
   eine leere Seite liefert. Ein Request gegen die Gewissheit, nichts zu verschlucken.
2. **Restrisiko:** Liefert ein Endpoint mitten im Lauf eine kurze Seite aus anderem Grund
   als Erschöpfung — etwa weil die Berechtigungsfilterung Elemente entfernt, *nachdem*
   gezählt wurde —, endet der Lauf zu früh. Ob Jira das auf Offset-Endpoints tut, ist
   unbestätigt (V-10). Das ist der eingetauschte Preis dafür, `total` nicht zu trauen, und
   steht hier, damit er nicht unbemerkt bleibt.

**Warum die Reihenfolge nötig ist:** `PageBeanProject` trägt `isLast` **und** `values`
(§2.3) — es erfüllt damit sowohl die Offset- als auch, bei naiver Prüfung, die
Cursor-Regel. Ohne festgelegten Vorrang würde `/rest/api/3/project/search --paginate` den
Cursor-Adapter wählen, die Items im nicht existierenden Feld `issues` suchen und mit einem
harten Fehler abbrechen. Regel 1 vor Regel 2, und Regel 2 verlangt zusätzlich `issues` —
damit ist der Fall in beide Richtungen dicht.

**Der Adapter wird genau einmal gewählt — anhand der ersten Seite — und gilt dann für den
ganzen Lauf.** Das ist keine Optimierung, sondern notwendig: Die **letzte** Seite jeder
Paginierung trägt naturgemäß **kein** Cursor-Feld mehr. Bitbucket liefert dort
`['page','pagelen','previous','size','values']` ohne `next` (live geprüft an Seite 5 von
5); Confluence lässt den `Link`-Header und `_links.next` weg — wörtlich: „If there are no
related URLs, the `Link` header will not be present in the response and neither will the
`next` property."; Jira liefert `isLast: true` ohne `nextPageToken`.

Daraus folgt die Regel:

- **Auf Seite 1:** Passt keiner der fünf Umschläge — also fehlt schon das Items-Feld —,
  bricht `--paginate` mit Exit 1 ab. Eine stille Kürzung sähe sonst wie ein vollständiges
  Ergebnis aus.
- **Auf jeder Seite, auch der ersten:** Ein fehlendes Cursor- bzw. `next`-Feld des
  gewählten Adapters ist das **reguläre Ende** — Exit 0. Das gilt ausdrücklich auch, wenn
  die erste Seite zugleich die letzte ist, und für ein leeres Ergebnis.
  **Diese Regel gilt nur für die cursorbasierten Adapter 2, 3 und 4.** Für die
  Offset-Adapter 0 und 1 gilt ausschließlich die Terminierungsbedingung aus ihrer
  Tabellenzeile; insbesondere wird `nextPage` **nicht** ausgewertet. Sonst würde
  `/rest/api/3/issue/{key}/comment --paginate` — `PageOfComments` hat nie ein `nextPage` —
  nach Seite 1 mit Exit 0 enden und von 250 Kommentaren 50 liefern, kommentarlos.

Ohne diese Unterscheidung würde jeder vollständige Lauf mit Exit 1 enden — der
mehrseitige auf der letzten Seite, der einseitige sofort.

**Terminierung zuerst über das explizite Ende-Signal**, falls vorhanden: `isLast == true`
(Jira-Cursor und Jira-Offset) beendet den Lauf, bevor Cursor-Vergleiche oder der
Loop-Guard überhaupt greifen. Sonst würde der dokumentierte Jira-Bug mit sich
wiederholendem `nextPageToken` ein vollständiges Ergebnis in Exit 1 verwandeln.

**Das Items-Feld ist Teil des Adapters**, nicht geraten: Ein fehlendes erwartetes Feld ist
ein Fehler, keine leere Ernte.

Die Allowlist-Prüfung erfolgt **nach** der Auflösung, auf der fertigen absoluten URL.

**Abbruchbedingungen, präzise:**

| Situation | Verhalten |
|---|---|
| **Adapter 2–4:** leere Seite **ohne** Folge-Cursor | Sauberes Ende, **Exit 0** |
| **Adapter 0 und 1:** leere Seite, gleich ob `total` schon erreicht ist | Sauberes Ende, **Exit 0**, vor jeder `total`- oder Loop-Guard-Prüfung. Ein zu hohes `total` — der Server zählt Elemente, die die Berechtigungsfilterung danach entfernt — darf nicht dazu führen, dass ein vollständiges Ergebnis als gekürzt gemeldet wird |
| Leere Seite **mit** bereits gesehenem Folge-Cursor | Loop-Guard |
| Cursor identisch zu einem bereits gesehenen | Loop-Guard (dokumentierter Jira-Bug) |
| Seitenlimit erreicht **und es existiert noch eine Folgeseite**, Limit **explizit** gesetzt | Ende mit **Exit 0** plus stderr-Hinweis, dass gekürzt wurde — der Nutzer hat es so gewollt |
| Seitenlimit erreicht **und es existiert noch eine Folgeseite**, **Default** (100) | Abbruch mit **Exit 1** und klarer Meldung — eine stille Kürzung bei einem Limit, das der Nutzer nie gewählt hat, wäre irreführend |
| Offset-Adapter: `startAt` wächst nicht streng monoton | Loop-Guard |
| Kein passender Umschlag auf Seite 1 (Items-Feld fehlt) | Abbruch mit Exit 1 (siehe oben) |
| **Adapter 2–4:** fehlendes Cursor-Feld auf **irgendeiner** Seite, auch der ersten | Reguläres Ende, **Exit 0** |
| **Adapter 0 und 1:** ausschließlich die Terminierungsbedingung ihrer Tabellenzeile — `isLast == true` bzw. unvolle oder leere Seite. Weder `nextPage` noch `total` werden ausgewertet | Reguläres Ende, **Exit 0** |
| **Adapter 0:** Seite mit **0 Elementen** | Sofortiges reguläres Ende, **Exit 0** — vor jeder Seitengrößen- oder Loop-Guard-Prüfung |
| `isLast == true` | Reguläres Ende, **Exit 0**, vor jeder Loop-Guard-Prüfung |

**Die Limitprüfung greift erst, wenn nach der abgerufenen Seite noch eine Folgeseite
existiert.** Ein Lauf, der auf genau der Limitseite regulär endet, ist vollständig →
Exit 0, **ohne** Kürzungshinweis. Ablesbar ist das an der Seite selbst nur bei den
**Adaptern 2–4** (Cursor, `next`) sowie bei Adapter 1, **wenn** die Antwort `isLast`
trägt.

**Bei Adapter 0 und bei Adapter 1 ohne `isLast`** — also gerade bei `PageOfComments` und
`PageOfWorklogs` — gibt es kein solches Signal: Eine volle Seite kann die letzte sein oder
nicht. Dort gilt: Ist die Terminierungsbedingung nicht eingetreten, wird eine Folgeseite
angenommen und der Kürzungshinweis erscheint. Eine zufällig exakt volle letzte Seite genau
am Limit wird also als gekürzt gemeldet. Das ist die verbleibende Unschärfe, und sie liegt
auf der sicheren Seite — lieber ein Hinweis zu viel als ein stillschweigend
abgeschnittenes Ergebnis. Andernfalls meldete ein Ergebnis mit exakt 100 Seiten
eine Kürzung, die nicht stattgefunden hat — beim Default sogar mit Exit 1.

Ein Treffer mit 0 Ergebnissen und eine Ergebnismenge, die ein exaktes Vielfaches der
Seitengröße ist, sind **normale Fälle** und dürfen nie als Endlosschleife gemeldet werden.

**Auch der gepufferte Zweig verwirft nichts.** Läuft `--paginate` mit `--jq` oder
`--template` und bricht die Paginierung ab, wird die bis dahin geerntete Menge gefiltert
ausgegeben; der Fehler geht auf stderr und in den Exit-Code. Dieselbe Zusage wie beim
Streaming-Zweig, nur an anderer Stelle.

**Loop-Guard verwirft keine Daten.** Greift er nach 40 erfolgreichen Seiten, werden diese
40 Seiten als **gültiges, geschlossenes JSON-Array** ausgegeben, die Ursache geht auf
stderr, und der Exit-Code ist 1. Ein serverseitiger Cursor-Bug darf nicht die gesamte
Ernte kosten.

**Streaming-Semantik, eindeutig festgelegt** (gilt für `--paginate` ohne `--jq`/`--template`
— mit Filter wird gepuffert, §3.2): Die Ausgabe wird streamend geschrieben. Das
öffnende `[` erscheint erst, wenn die **erste** Seite erfolgreich geholt wurde. Bricht die
Paginierung danach ab, wird das Array **ordnungsgemäß geschlossen** und der Fehler über
stderr und den Exit-Code signalisiert — niemals über abgeschnittenes JSON. stdout bleibt
damit unter allen Umständen parsbar. (Die frühere Formulierung verlangte gleichzeitig
Streaming und „kein halb geschriebenes Array"; das war nicht erfüllbar.)

---

## 6. Fehlernormalisierung

Ein Normalisierer übersetzt die acht Formen aus §2.4 in:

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
- **Site existiert nicht:** `404` mit Nicht-JSON-Body **auf dem Site-Host** bedeutet, dass
  die Site nicht existiert oder falsch geschrieben ist — nicht, dass die Ressource fehlt.
  Am Status unterscheidbar, live geprüft 2026-08-09: `zzz-no-such-site-atl.atlassian.net`
  → `404 text/html`, während `ecosystem.atlassian.net` bei fehlender Auth `401 text/html`
  liefert. Die Meldung nennt den konfigurierten Host und `atl context show`.
- **Jira-Feldfehler** (§2.4 Form 1): `errorMessages` wandert nach `Messages`, die Map
  `errors` nach `Fields` — bei einem abgelehnten `issue create` ist genau diese Zuordnung
  von Feldname zu Fehlertext die nützliche Information.
- **Leerer oder nicht-JSON-Body** ist ein regulärer Fall mit eigenem Zweig, kein
  Unmarshal-Fehler. Ein HTML- oder Klartext-Body (§2.4 Form 7) wird **niemals roh
  ausgegeben** — stattdessen Status, Produkt, Ziel-Host und ein kurzer Hinweis.
- Ein `404` in der **Gateway-Form** (Form 6) erzeugt den Hinweis, dass die gecachte
  `cloudId` veraltet sein könnte, samt Nennung von `atl context refresh-cloudid`.
- Ein `404` in **Confluence-v2-Form** (Form 2) auf einer Ressource, die existieren
  sollte, ist typischerweise ein Berechtigungs- oder Scope-Problem — Confluence antwortet
  unautorisiert mit 404, nicht mit 401 (live belegt). Der Hinweis nennt fehlende Scopes,
  **nicht** eine veraltete cloudId.
- **Antworten des Token-Endpoints** (§2.4 Form 8) werden am Feld `error` erkannt, nicht
  am Status: `invalid_grant`, `unauthorized_client` oder `invalid_client` → **Exit 4**
  mit Re-Login-Hinweis, unabhängig vom HTTP-Status. Notwendig, weil die beiden Systeme
  sich unterscheiden — live geprüft 2026-08-09: Atlassian antwortet je nach Fall mit
  **400 oder 403**, Bitbucket mit **400** (RFC 6749 §5.2 schreibt 400 vor). Genau deshalb
  entscheidet das `error`-Feld und nicht der Status; niemand darf 403 fest verdrahten. Ohne
  diese Regel liefe das von §3.4 selbst zitierte Skriptmuster
  `if [ $? -eq 4 ]; then atl login; fi` bei Bitbucket ins Leere und retryte endlos.
- Beim Bitbucket-410 wandert `data.announcement_url` aus der **obersten** Ebene (§2.4
  Form 3) in `Messages` — bei einer Deprecation ist genau diese URL der nützliche Teil.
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
| Integration | `-tags integration` gegen eine Scratch-Site, nur manuell. Klärt V-0 bis V-7. |

### P1 — muss vor dem Merge grün sein

| # | Test | Erwartung |
|---|---|---|
| 1 | `TestBaseURL_Matrix_AllCells` | Jede Zelle aus §2.2; exakte End-URL, **kein doppeltes Segment** |
| 2 | `TestPaginate_JiraPostSearchJql_CursorInBody` | Seite 2 ist ein POST auf dieselbe URL mit `nextPageToken` im Body |
| 3 | `TestNextPage_ConfluenceRelative_UnderExBase_KeepsCloudIdPrefix` | Base `…/ex/confluence/CID`, `Link: </wiki/api/v2/pages?cursor=X>` → Folge-URL ist `…/ex/confluence/CID/wiki/api/v2/pages?cursor=X`. **Der Test muss unter RFC-3986-Auflösung fehlschlagen.** |
| 4 | `TestPaginate_Confluence_LinkHeaderStripped_FallsBackToLinksNext` | `_links.next` greift, mit derselben Präfix-Erhaltung |
| 5 | `TestErrors_Bitbucket401_EmptyBody` und `_BearerJsonBody` | Beide Varianten → Exit **4**, kein Unmarshal-Fehler |
| 6 | `TestErrors_ClassicSite401_TextHtmlBody` | `Content-Type: text/html` → Exit 4, **kein rohes HTML** auf stderr |
| 7 | `TestErrors_UnknownSite_FullHtmlPage` | Unterscheidbare „Site nicht gefunden"-Meldung, kein Auth-Fehler |
| 8 | `TestErrors_GatewayShape_404_HintsRefreshCloudId` | Nennt `atl context refresh-cloudid` |
| 9 | `TestErrors_ConfluenceV2_404_HintsScopes_NotStaleCloudId` | Berechtigungshinweis, nicht cloudId |
| 10 | `TestOAuth_SecondInvocation_NoTokenEndpointCall` | Zwei Aufrufe innerhalb der Access-Token-Lebensdauer → **null** Token-Endpoint-Calls, **kein** Lock |
| 11 | `TestPaginate_EmptyPage_NoCursor_TerminatesCleanly` | `[]`, **Exit 0** |
| 12 | `TestPaginate_LoopGuard_EmitsCollectedPages` | 40 Seiten geerntet, dann Cursor-Wiederholung → gültiges Array auf stdout, Warnung auf stderr, Exit 1 |
| 13 | `TestPaginate_NextURLForeignHost` | Abbruch **vor** dem Request |
| 14 | `TestAllowlist_SuffixSpoof` | `evil.atlassian.net.attacker.com`, `A.B.ATLASSIAN.NET`, Punycode — abgelehnt |
| 15 | `TestAllowlist_ConfiguredCustomDomainAccepted_ForeignNextRejected` | `go.jira.acme.com` als Site akzeptiert; `next` auf eine fremde Custom Domain abgelehnt |
| 16 | `TestProbe_BothBasesFail_IsAuthError_NotClassification` | Exit 4; **keine** Credential-Art persistiert |
| 17 | `TestProbe_403InsufficientScopes_IsExit4` | Exit 4, aber von „Credential ungültig" unterscheidbare Meldung |
| 18 | `TestKeyringUnavailable_AbortsWithGuidance` | **Exit 1**, nennt `--store file` und `--store insecure` |
| 19 | `TestKeyringBlobTooBig_AbortsWithGuidance` | Injiziertes `ErrSetDataTooBig` → **Abbruch**, kein automatischer Fallback |
| 20 | `TestRedaction_TokenNeverAppears` | Token-Muster fehlt in stdout, stderr und im Panic-Pfad |
| 21 | `TestContextIsolation_EnvToken_FlagContext` und `_EnvContext` | Beide Varianten identisch abgesichert |
| 22 | `TestApiCommand_MutatingMethod_PrintsTargetSite` | Auch `atl api -X POST` nennt Kontext und Site |
| 23 | `TestRefreshRotation_TwoProcessesRace` | Genau ein Tausch; der andere wartet und liest neu |
| 24 | `TestRefreshRotation_LockTimeout_ExitIs1` | **Nicht** Exit 4 |
| 25 | `TestJira410_HintsAtSearchJql` | Meldung nennt `/rest/api/3/search/jql` |
| 26 | `TestBitbucketOAuth_UsesOwnEndpoints` | Token-Request an `bitbucket.org/site/oauth2/access_token`, **nicht** `auth.atlassian.com` |
| 27 | `TestExitCode_UserCancel_Is2` | Ctrl-C bzw. abgebrochener Browser-Flow → Exit 2 |
| 28 | `TestApiFlags_MatchGhSemantics` | `-F k=50` erzeugt `50` (Zahl), `-f k=50` erzeugt `"50"` (String) |
| 29 | `TestPaginate_JiraOffsetBean_ProjectSearch` | `isLast:false` + `startAt/maxResults/total` → mehrere Seiten, **nicht** Ende nach Seite 1 |
| 30 | `TestPaginate_JiraOffset_NoIsLast_UsesShortPage` | `PageOfComments`-Shape: Ende an der unvollen Seite, **nicht** über `total`. Fixture deckt zusätzlich die exakt volle letzte Seite ab (dann ein Extra-Request auf die leere Seite) |
| 31 | `TestPaginate_UnknownShape_FailsLoud` | Antwort ohne Cursor- und Offset-Feld → Exit 1, keine stille Seite-1-Ernte |
| 32 | `TestPaginate_ItemFieldPerShape` | `issues` / `values` / `comments` / `results` — je ein Golden File; fehlendes Feld = Fehler |
| 33 | `TestErrors_TokenEndpoint_InvalidGrant_IsExit4` | Getrennt für Atlassian (403) und Bitbucket (400) |
| 34 | `TestCloudId_TenantInfo_NonJson_Redirect_404` | Eigene Meldung mit `--cloud-id`-Hinweis; **kein** Auth-Fehler, **kein** Redirect-Follow auf `id.atlassian.com` |
| 35 | `TestLogout_RemovesRefreshAccessAndClientSecret` | Alle drei Einträge weg; Access-Token überlebt den Logout **nicht** |
| 36 | `TestContextDelete_NoOrphanKeyringEntries` | Keyring nach dem Löschen leer für diesen Kontext |
| 37 | `TestFirstRun_NoConfig_ExitsWithLoginHint` | Exit 4, nennt `atl login`; kein Panic, keine leere Config |
| 38 | `TestMixedProductContext_Jira3LO_BitbucketApiToken` | Authenticator-Auswahl je Produkt in **einem** Kontext |
| 39 | `TestProbe_BitbucketOnlyContext_NoJiraProbe` | Kontext ohne Site-Host → kein `/rest/api/3/myself`, kein Exit 4 |
| 40 | `TestConfig_UnknownKeysPreservedOnRewrite` | `atl config set` wirft unbekannte Felder **nicht** weg |
| 41 | `TestConfig_NewerVersion_Aborts` / `_Corrupt_Exit1_NotPanic` / `_AtomicWrite` | Schema-Handhabung aus §4.2 |
| 42 | `TestConfig_GroupWritable_RefusesCredentialExec` | Zu offene Rechte → Ausführung verweigert |
| 43 | `TestApiCommand_ImplicitPostViaDashF_PrintsTargetSite` | `-F` ohne `-X` ist ein POST und muss die Ziel-Site-Zeile erzeugen |
| 44 | `TestPaginate_MaxPagesReached_ExplicitIs0_DefaultIs1` | Beide Exit-Codes aus §5 |
| 45 | `TestPaginate_LastPage_NoNextField_ExitIs0` | **Je Adapter.** Vollständiger mehrseitiger Lauf endet mit Exit 0, obwohl die letzte Seite kein Cursor-Feld trägt |
| 45b | `TestPaginate_SinglePage_NoCursorAtAll_ExitIs0` | **Je Adapter.** Erste Seite ist zugleich letzte (Bitbucket `['page','pagelen','size','values']`, Confluence ohne `Link` und ohne `_links.next`) → Items, Exit 0. Muss unter Erkennung am Cursor-Feld fehlschlagen |
| 45c | `TestPaginate_AdapterPrecedence_PageBeanIsOffsetNotCursor` | `PageBeanProject` mit `isLast:false` wählt den **Offset**-Adapter; assertiert auf den gewählten Adapter, nicht nur auf die Seitenzahl |
| 46 | `TestPaginate_JiraIsLastTrue_WithRepeatedToken_ExitIs0` | `isLast` schlägt den Loop-Guard |
| 47 | `TestPaginate_GetSearchJql_CursorAsQueryParam` | GET-Variante nutzt Query-Parameter statt Body |
| 48 | `TestProbe_ConfluenceOnlyContext_UsesConfluenceEndpoint` | Kein `/rest/api/3/myself`, kein Exit 4 bei reinem Confluence-Scope |
| 49 | `TestPaginate_WithJq` / `_WithTemplate` / `_WithIncludeIsUsageError` | Filter puffern; `-i` + `--paginate` → Exit 1 |
| 50 | `TestPaginate_Slurp_ReturnsPageObjects` | **Je Adapter.** `--slurp` liefert Seitenobjekte statt Items; bei Adapter 0 ein Array von Arrays |
| 51 | `TestLogin_Headless_StoreFile_WithPassphraseEnv` | Token über stdin **und** Passphrase über ENV → Credential liegt verschlüsselt vor; der dokumentierte Ausweg funktioniert wirklich |
| 52 | `TestExec_SchemeFromCredentialKind` | Basic bei `api-token`, Bearer bei OAuth — aus der Config, nicht aus der Ausgabe |
| 53 | `TestExec_StderrIsRedacted` | Token im stderr des Kindprozesses erscheint maskiert |
| 54 | `TestContextRename_RekeysKeyringEntries` | Nach dem Rename sind alle drei Einträge unter dem neuen Namen erreichbar, unter dem alten keiner |
| 55 | `TestSigintDuringRotation_Deferred` | Erstes Signal wird bis nach dem Persistieren aufgeschoben, zweites bricht ab |
| 56 | `TestErrors_JiraFieldErrors_MapToFields` | `errors`-Map landet in `APIError.Fields` |
| 57 | `TestFirstRun_ContextAndConfigCommandsWork` | `atl context list` auf leerer Config → Exit 0 mit leerer Liste, kein Auth-Fehler |
| 58 | `TestApiFlags_ArraySyntax` | `-F 'fields[]=a' -F 'fields[]=b'` erzeugt `["a","b"]` |
| 59 | `TestPager_DoesNotAffectExitCode` | Exit-Code von `atl`, nicht vom Pager |
| 60 | `TestOutput_StdoutPipedStderrTty_WarningsStillShown` | JSON auf stdout, Warnung auf stderr |
| 61 | `TestApiOutput_IsJsonEvenAtTty` | `atl api` liefert am TTY dieselben Daten wie in der Pipe, nur eingerückt — keine Tabelle |
| 62 | `TestEnvSiteContradictsContext_ExitIs1` | `ATL_SITE` widerspricht der Kontext-Site → Exit 1 |
| 63 | `TestLogout_KeepsContextLine` / `_PurgeRemovesIt` | Ohne `--purge` bleibt die Zeile, damit `--renew` weiter funktioniert |
| 64 | `TestPaginate_MaxPagesReached_StdoutIsValidArray` | Auch beim Limit steht ein geschlossenes, parsbares Array auf stdout |
| 65 | `TestPaginate_ExactlyMaxPages_Complete_ExitIs0_NoTruncationWarning` | Lauf endet auf genau der Limitseite regulär → vollständig, kein Kürzungshinweis |
| 66 | `TestPaginate_OffsetItemField_Discovered` | `worklogs`, `histories`, `dashboards`, `comments`, `values` — je ein Golden File; das Array-Feld wird bestimmt, nicht aus einer Liste geraten |
| 67 | `TestPaginate_OffsetItemField_TieBreak` | `WorkflowSearchResponse` (`statuses`+`values`) → `values`; `PageOfCreateMetaIssueTypes` → `issueTypes`; `PageOfCreateMetaIssueTypeWithField` → `results`. **Keiner davon darf abbrechen** |
| 67b | `TestPaginate_OffsetNoOrUnknownArrayField_FailsWithCandidates` | `ExpandPrioritySchemePage` (kein Array) und ein Umschlag mit zwei unbekannten Array-Namen → Exit 1, Meldung nennt die Kandidaten |
| 68 | `TestPaginate_OffsetWithoutNextPage_ContinuesUntilShortPage` | `PageOfComments` mit 250 Treffern liefert alle 250, nicht 50 |
| 68b | `TestPaginate_OffsetTotalIsPerPage_StillHarvestsAll` | `total` = Seitenlänge (Worklog-Lesart) → der Lauf endet trotzdem erst an der unvollen Seite |
| 68c | `TestPaginate_OffsetEmptyPageBeforeTotalReached_ExitIs0` | `total: 250`, aber leere Seite bei `startAt: 100` → Exit 0 ohne Kürzungshinweis |
| 68d | `TestPaginate_OffsetExceedsTotal_WarnsOnlyWithIsLast` | `PageBean` mit `isLast` und mehr Elementen als `total` → stderr-Warnung, kein Abbruch. `PageOfWorklogs` ohne `isLast` und `total` = Seitenlänge → **keine** Warnung über mehrere Seiten |
| 68e | `TestPaginate_OffsetServerCapsMaxResults` | Request `maxResults=500`, Antwort `maxResults=100` mit 100 Items → Lauf geht weiter, `startAt` wächst um **100** |
| 68f | `TestPaginate_OffsetFullLastPage_AtLimit_WithAndWithoutIsLast` | Mit `isLast: true` → Exit 0 ohne Hinweis; ohne `isLast` → Folgeseite angenommen |
| 68g | `TestPaginate_OffsetMaxResultsMissingOnLaterPage` | Folgeseite ohne `maxResults`, Request ohne Wert → Schrittweite aus Seite 1; kein Stillstand |
| 69 | `TestPaginate_BareArray_UsesStartAtUntilShortPage` | Nacktes Array + `startAt`; Ende bei unvoller Seite |
| 69b | `TestPaginate_BareArray_EmptyFirstPage_ExitIs0` | Leeres Suchergebnis ohne `maxResults` im Request → Exit 0, **kein** Loop-Guard |
| 70 | `TestPaginate_OffsetStartAtNotAdvancing_LoopGuard` | `maxResults: 0` **bei nicht-leerer Items-Liste** → Loop-Guard statt 100 identischer Requests. Das Fixture ist bewusst synthetisch: Jira klemmt `maxResults=0` live auf 1 hoch. Bei leerer Liste greift stattdessen die Leere-Seite-Regel mit Exit 0 |
| 71 | `TestApiFlags_SlurpWithoutPaginate_IsUsageError` | Exit 1 |
| 72 | `TestPaginate_BufferedBranch_MidStreamError_EmitsFilteredPartial` | Mit `--jq` wird die geerntete Menge gefiltert ausgegeben |
| 73 | `TestErrors_SiteHost404NonJson_MeansUnknownSite` | Von `401` (Auth) unterscheidbare Meldung |

### P2

`TestRedirect_CrossHost_DropsAuthorizationHeader`; `TestRetry_429_RespectsRetryAfter`
(inkl. HTTP-Date und absurdem Wert → gedeckelt); `TestOutput_TTYvsPipe`, `NO_COLOR`,
`--json` am TTY, `--jq` auf einem Fehlerobjekt; `TestExpiryWarning_ApiToken_14Days`;
`TestExpiryWarning_OAuth_BasedOnLastRotation`; `TestNoAuthTokenCommand`;
`TestVerboseNeverPrintsAuthorizationHeader`;
`TestExec_NonZeroExit / EmptyStdout / Timeout` (alle → Exit 4);
`TestExec_MissingCommand_IsExit1`; `TestAuthRefresh_ForcesRotation`;
`TestAuthWhoami_ShowsAccountAndContext`; `TestCloudIdFromTenantInfo_NoAuthRequired`.

### P3

Windows: `os.UserConfigDir()`-Pfad, Owner-only-ACL, VT-Processing. Argon2id-Parameter;
falsche Passphrase → klare Meldung statt Panic. Completion-Skripte für vier Shells.

### Nicht unit-testbar — anders abgedeckt

V-0 bis V-7 (§9) brauchen echte Credentials und laufen unter `-tags integration` gegen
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
| **V-0** | Funktionieren **scoped** API-Tokens auch gegen `{site}`, oder nur gegen `api.atlassian.com/ex/…`? Derselbe Token gegen beide Hosts auf `/rest/api/3/myself`. | **blockierend** | **Vor** §4.3. Fällt es anders aus, ändert sich §2.2 und der Probe entfällt womöglich ganz |
| V-1 | Byte-Größe von Refresh- und Access-Token gegen das 2560-Byte-Limit (§2.5) — entscheidet, ob der Access-Token-Cache im Keyring liegen kann | **blockierend für §4.4** | Beim ersten echten OAuth-Login |
| V-2 | Existiert ein **absolutes** Maximum für 3LO-Refresh-Tokens? (Doku sagt nein) | nicht blockierend | Beobachtung im Betrieb |
| V-3 | Genaues Scope-Set für Bitbucket `repo list` und `pr list` | offen | Bei den Bitbucket-Commands |
| V-4 | Auf welche Hosts leiten Attachment-/Datei-Downloads um (Media-Hosts)? | offen | Redirect-Kette live aufzeichnen, §4.5 nachschärfen |
| V-5 | Bleibt unter `/ex/confluence/{cloudId}` das `/wiki`-Präfix erforderlich? Der frühere „Beleg" war eine 404-Antwort des Gateways, die nur den Anfragepfad zurückspiegelt und nichts beweist. | **blockierend für §5** | Ein authentifizierter Aufruf mit echter cloudId |
| V-6 | Unterstützt Atlassian 3LO inzwischen PKCE? Quelle stammt von 05/2024. Falls ja, entfällt die Bring-Your-Own-App-Pflicht für den interaktiven Flow. | nicht blockierend | Vor dem OAuth-Task einmal prüfen |
| V-7 | Liefert `/rest/api/3/search/jql` ohne `fields`-Angabe nur IDs? | nicht blockierend | Beim ersten authentifizierten Suchaufruf |
| V-11 | Welche 3LO-Scopes braucht `atl` tatsächlich? Der aktuelle Default ist aus der Doku übernommen, **nicht** gegen eine echte App geprüft — ein zu enger Satz scheitert erst beim ersten Schreibzugriff, ein zu weiter fragt mehr Rechte ab als nötig. | nicht blockierend, aber vor dem ersten Release zu klären | Beim ersten echten 3LO-Login |
| V-10 | Liefert ein Jira-Offset-Endpoint mitten im Lauf eine kurze Seite, weil die Berechtigungsfilterung nach dem Zählen Elemente entfernt? Dann endet der Lauf zu früh (§5, Restrisiko). Prüfung: Issue mit rollenbeschränkten Kommentaren, `total` gegen `len(comments)` je Seite | nicht blockierend, aber **vor dem Schließen** des Pagination-Tasks zu prüfen | Erster authentifizierter Integrationslauf |
| V-9 | Bedeutung von `total` bei `PageOfWorklogs`/`PageOfChangelogs` — Seiten- oder Gesamtzahl? Die Swagger widerspricht sich (§5). **Nicht blockierend**, weil die Terminierung bewusst nicht mehr von `total` abhängt; die Antwort verbessert nur die Warnung aus §5 | nicht blockierend | Beim ersten authentifizierten Worklog-Aufruf |
| V-8 | Verhalten von `{site}/_edge/tenant_info` jenseits des einen verifizierten Hosts: Custom Domain, Site mit erzwungenem SSO, Site mit IP-Allowlist. Belegt ist bisher nur `ecosystem.atlassian.net` → 200; Nachbarhosts liefern 404 bzw. 302 auf `id.atlassian.com`. | **blockierend für §4.2** | Vor dem Login-Task, gegen eine echte Custom-Domain-Site |

Blockierende Punkte blockieren ihre jeweilige Task, nicht die Planung.
