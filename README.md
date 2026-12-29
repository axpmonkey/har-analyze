# HAR Analyze

HAR Analyze turns a browser's network recording (a HAR file) into answers: which requests
failed, which were slow, and whether the time went to the server, the network or the browser. It
gives the exact times and request details you need to find the same requests in server logs.

It comes in two forms that share the same analysis, so their figures always agree:

- **A desktop window**, `har-analyze-gui`, with 3 linked tabs: **Triage** (KPIs, phase attribution,
  clickable findings and live evidence tables), **Waterfall** (with a collapsible timeline strip,
  stall/timeout overlays, in-flight concurrency and JVM request inspector), and **Compare**. On
  Windows it is one `.exe` with nothing to install.
- **A command**, `har-analyze`, for terminals, scripts and custom thresholds.

Everything runs on your computer. HAR Analyze never uploads a capture and never contacts the
servers in it.

![The Waterfall tab: collapsible timeline strip with timeout ceiling line, error burst band and in-flight concurrency above the request waterfall and 3-column JVM inspector](docs/waterfall.png)

*A made-up checkout page: the shipping quote hits a ~2 s gateway timeout three times (`nginx/1.25.4`, status 504), then succeeds.*

**Contents:** [Windows program](#get-started-the-windows-program) ·
[Record a HAR file](#record-a-har-file) · [Using the window](#using-the-window) ·
[Finding the cause](#finding-the-cause) · [Run with uv](#run-from-a-terminal-with-uv) ·
[Command line](#command-line) · [Reading the figures](#reading-the-figures) ·
[Sharing safely](#before-you-share-a-har-file) · [Supported captures](#supported-captures) ·
[Limits](#limits)

## Get started: the Windows program

1. Download `har-analyze-gui.exe` from the
   [latest release](https://github.com/axpmonkey/har-analyze/releases/latest).
2. Double-click it. Python is not needed, and nothing is installed.
3. Select **Open** and choose a HAR file, or drop one on the window.

No HAR file yet? See [Record a HAR file](#record-a-har-file).

**If Windows SmartScreen warns you:** the program is not code-signed, so Windows may not recognise
it the first time. To check your download, run this in PowerShell in the download folder and
compare the result with the `har-analyze-gui.exe.sha256` file in the same release:

```powershell
Get-FileHash .\har-analyze-gui.exe -Algorithm SHA256
```

If they match, choose **More info**, then **Run anyway**.

**To open a capture from PowerShell**, give its path, in quotes if it contains spaces:

```powershell
.\har-analyze-gui.exe "C:\captures\slow login.har"
```

The program needs 64-bit Windows. It is the window only; for the `har-analyze` command, or on
macOS and Linux, [run it with uv](#run-from-a-terminal-with-uv).

## Record a HAR file

Open the developer tools **before** you reproduce the problem: the browser records only while they
are open.

| Browser | Steps |
| --- | --- |
| Chrome, Edge | Press **F12** (**Cmd+Option+I** on macOS) and select **Network**. Tick **Preserve log**. Reproduce the problem, then select the download arrow (**Export HAR**). |
| Firefox | Press **F12** (**Cmd+Option+I** on macOS) and select **Network**. In the gear menu, tick **Persist Logs**. Reproduce the problem, then right-click any request and choose **Save All As HAR**. |
| Safari | Turn on the web developer features in Safari's **Advanced** settings. Choose **Develop > Show Web Inspector**, select **Network** and turn on **Preserve Log**. Reproduce the problem, then select **Export**. |

For a capture that is worth analysing:

- **Keep the log across pages.** Without *Preserve log*, a redirect or sign-in erases the requests
  before it.
- **Know whether the cache matters.** Tick **Disable cache** to see a first visit; leave it off to
  see what a returning user gets.
- **Record only the problem.** A short capture is easier to read and holds less private data.
- **Note the time and what you clicked**, so you can match the capture to server logs.

> A HAR file can contain passwords and session cookies. Read
> [Before you share a HAR file](#before-you-share-a-har-file) before you send one to anybody.

## Using the window

The line above the tabs always shows the most serious level of finding, the number of requests and
the time they span, the longest request, the bytes transferred, and the tool that made the capture.

### Triage: what is wrong

Start here. The tiles show the headline figures (requests, failures, typical and tail latency,
bytes transferred, capture duration) followed by a proportional **Time attribution** bar. Below
them:

- **Key Findings**, each with confidence, guidance, and a **Show requests** drill-down link.
- **Live evidence tables** switched by pill buttons — **Incidents**, **Stalls**, **Timeouts**,
  **5xx Origins**, **Elapsed**, **Slow Endpoints**, **Hosts**, **Nodes**, **Sessions**, plus a
  **More evidence** dropdown for appendix and front-end tables.

Double-click any row to list its requests on the **Waterfall** tab.

### Waterfall: what happened, in order

A collapsible **Timeline & Concurrency** strip sits above the waterfall table, plotting latency
(`Total duration` or `Wait (TTFB)`, linear or log) with shaded **stall** and **error burst** bands,
dashed **timeout cluster** ceiling lines, and an x-linked **in-flight concurrency** curve. Click
**Brush range** to drag a time window and live-filter the waterfall below, or click any point to
select its request.

Below it, every request is one row on a shared time axis split by phase colour. Selecting a request
opens a 3-column inspector (**Timings + Server-Timing**, **Tier & Error Clues** including responder
fingerprints and Java exceptions, and **Log Correlation (UTC)** with **Copy for log search**).

| To | Do this |
| --- | --- |
| Find requests | Type part of a URL, status, IP address, node/route, Java exception or correlation ID |
| Narrow the list | Choose a host or type, or switch on **Failures only** |
| Brush a time window | Click **Brush range** in the timeline strip and drag the window to live-filter the waterfall below |
| Sort | Click a column heading |
| See one request in full | Click it: 3-column inspector with phase times + `Server-Timing`, tier & error clues (responder fingerprint, proxy reason, Java exception/frame, sizes), and UTC log correlation |
| Look it up in server logs | Select **Copy for log search** beside the details: UTC send estimate, first byte, finish time, clock-offset warning, server IP, node/route, Java exception and correlation IDs |
| Zoom in time | Hold **Ctrl** (**⌘** on macOS) and scroll over the bars, or use **-** and **+** |
| See every listed request again | Select **Fit** |

### Compare: what changed

Open the later capture, such as the one after a fix, then select **Compare…** (or the **Compare**
tab) and choose the earlier one. **Swap before and after** turns them round. The table lists every
endpoint that is newly failing, slower, fixed, faster, still failing, or in one capture only.
Double-click a row to see its requests in the open capture, and **Export comparison** to save it.

- **Slower** and **faster** require a change of at least 100 ms and 25% in the median
  recorded wait for successful network 2xx responses. The sample counts exclude failures,
  redirects, expected responses, local responses and missing waits.
- **Fixed** requires measured network 2xx responses for every previously failed URL with
  the same method, including query values, and no observed failures for the template.
  A different ID or token can leave recovery unverified. Request bodies and users may differ.
  Local responses and redirects have separate labels. Confirm the operation in the application.
- An asterisk marks fewer than five measured waits on either side. Repeat the comparison.
  Maximum, p95 and p99 occupy separate rows. A missing measurement leaves the change blank
  or marked with a dash. Check the number of measured responses and the transfer coverage.

Record both captures the same way: same browser, same steps, same cache setting.

### Export and options

**Export ▾** saves the canonical report as HTML, Markdown, Brief Markdown (≤ 5 KiB), JSON, or
Events JSONL.

The toolbar offers **Profile** (`compatibility`, `interactive`, `enterprise`, `reporting`) and
**Options…**, where you can configure the slow endpoint threshold, load a `config_facts.json` file
for timeout-cluster matching, choose a display timezone, edit `--expect` rules, or toggle
unredacted query strings. The window follows the system's light or dark appearance.

### Reading the evidence

Use the following starting points for browser wait in milliseconds. Set thresholds to match
the workload. A value must exceed a limit to enter its severity band.

| Profile | Medium | High | Critical |
|---|---:|---:|---:|
| compatibility | — | 10,000 or `--slow-ms` | — |
| interactive | 500 | 2,000 | 5,000 |
| enterprise | 1,000 | 5,000 | 10,000 |
| reporting | 5,000 | 15,000 | 30,000 |

**Activity.** Known activity counts overlapping requests once. Concurrent time is the
subset with at least two observed requests. Confirmed idle, known activity and indeterminate
time partition the observed window. An unknown end prevents later claims of idle or
exclusive time. Streams are separate. Regular GETs and heartbeat or telemetry paths are
possible background activity and stay in the totals.

**Linked requests.** The report follows HAR redirects and explicit initiators, including
the top script frame, within the same page reference. The sequential paths omit overlaps,
ambiguous initiator URLs and unknown durations. Active time excludes gaps. A linked path
can include background work or a user pause. Use a browser trace to check rendering and
interaction impact. Ranked costs can overlap and should never be summed as savings.

**Outliers.** With at least ten measured successful waits per endpoint, a wait must
exceed the median by more than the largest of 500 ms, the median and six median absolute
deviations (MAD). Route comparisons require five samples per response hint on the same
endpoint and a median difference greater than both 500 ms and the faster median.
A routing hint may identify a proxy. Check workload mix and actual responders.
A near-timeout success falls between 90% and 100% of the failure cluster median on
the same endpoint and timing basis. A timer or cause still needs independent verification.

**Transfers.** Recorded transfer, reconstructed header-plus-body totals and body-only
lower bounds are disjoint. Encoded, decoded and header observations have independent
coverage. Repeat body savings count known body bytes after the first static download
with a matching ETag and no observed Vary or forced revalidation. Requests starting before the first download completes are excluded. Check actual
request directives, expiration and browser cache settings before treating this as savings.

### How findings are ranked

- **Failures of the page's own site lead.** When several unrelated sites never answered, as
  happens with blocked ads and trackers, they become one Medium finding that names the hosts. They
  are still counted as failures. If the application needs one of them, treat it as an outage.
- **Wait thresholds** apply to measured non-5xx waits. Compatibility marks waits above
  the threshold High. A leading wait above 800 ms and at least four times the median can
  also be Medium when the capture has at least ten waits.
- **Confidence** describes the evidence behind a finding. Severity describes its priority.
  Check the underlying requests before inferring a cause from a pattern.
- **Retries are joined up.** When a request failed and was sent again until it worked, or kept
  stopping at the same length, one finding says how often and whether it points to a timeout.
- **A long wait for one endpoint counts.** When one endpoint was the only thing in progress for at
  least 1 s, and for a fifth of the time that requests were in progress, it is a Medium finding.
- **An error run needs a shared cause.** Only network errors and 5xx responses count; a missing
  image does not.

## Finding the cause

Start with the largest phase of the slow requests. These are places to look, not proof: a browser
sees only its own side of the connection.

| What you see | What it often means | Where to look next |
| --- | --- | --- |
| **Wait (TTFB)** dominates | The application, a database or a proxy on the way is slow, or the round trip is long | Server and proxy logs for the same time window |
| **Wait** is similar on every request to a host, even small static files | Network distance or a slow proxy, more than the application | Compare with **TCP connect**, which is about one round trip |
| **Receive** dominates | A large body, a slow link, or a server that streams its answer | Response size, compression, paging |
| **Queued** is long | The browser held the request back, often because all its HTTP/1.1 connections to that host were busy | Requests running at the same moment; HTTP/2 |
| **DNS**, **TCP connect** or **TLS** on many requests to one host | Connections are not being reused | Keep-alive settings on the server and each proxy |
| Several failures with nearly the same duration | A timeout somewhere on the path | Timeout settings with that length (`--config-facts`) |
| Requests sent apart, all answered together (host-wide stall) | Possible JVM stop-the-world GC pause, thread-pool exhaustion, or DB lock contention | JVM GC logs, thread dumps, and proxy logs for the stall window |
| Failures on different endpoints at the same moment | Something they share failed | The shared proxy, server or database |
| Status 0 with a network error | No usable response reached the browser | The error category; firewalls, certificates, ad blockers |
| A gap with no requests | The browser was busy, or waiting for the user | JavaScript work, in the browser's own profiler |

To match a request with server logs, use **Copy for log search** on the Waterfall tab. The times come
from the browser's clock, so allow for a difference with the server's.

## Run from a terminal with uv

Use this on macOS or Linux, or on Windows when you want the command as well. You need
[uv](https://docs.astral.sh/uv/getting-started/installation/), which provides Python 3.14 or 3.15 if
necessary, and Git.

**Install the command and the window:**

```bash
uv tool install "har-analyze[gui] @ git+https://github.com/axpmonkey/har-analyze"
```

Then, from any folder:

```bash
har-analyze-gui capture.har        # open the window
har-analyze analyze capture.har    # print the report in the terminal
```

If the commands are not found, run `uv tool update-shell` and open a new terminal.

| To | Run |
| --- | --- |
| Install the command without the window | `uv tool install "har-analyze @ git+https://github.com/axpmonkey/har-analyze"` |
| Try it once without installing | `uvx --from "git+https://github.com/axpmonkey/har-analyze" har-analyze analyze capture.har` |
| Update | `uv tool upgrade har-analyze` |
| Remove | `uv tool uninstall har-analyze` |

To work on the code, run it from a clone:

```bash
git clone https://github.com/axpmonkey/har-analyze.git
cd har-analyze
uv run --extra gui har-analyze-gui capture.har
uv run har-analyze analyze capture.har
```

Installing needs internet access; analysing a file does not.

## Command line

```bash
har-analyze analyze capture.har                 # JVM triage report in the terminal
har-analyze analyze capture.har --full          # full terminal report with appendix & front-end
har-analyze analyze capture.har -o report.md    # full report as Markdown
har-analyze analyze capture.har --brief         # short Markdown summary, at most 5 KiB
har-analyze analyze capture.har --json out.json # also write every figure as JSON
har-analyze analyze capture.har --slow-ms 2000  # call an endpoint slow above 2 s, not 10 s
har-analyze analyze capture.har --profile interactive
har-analyze analyze capture.har --profile enterprise --endpoint-wait '/reports/*=5000,15000,30000'
har-analyze analyze capture.har --profile custom --wait-limits 250,1000,3000
har-analyze compare before.har after.har        # what changed between two captures
```

`compare` takes `-o`, `--json`, `--expect` and `--path-rule`, which work as for `analyze`.

The beginning of `--brief` for a sample capture (shortened):

```text
# HAR brief: checkout.har

- Verdict: ▲ High: 7 findings (15 requests in 7.84 s · longest 2.01 s · 365.7 KiB transferred · 98% Wait (TTFB); query values redacted)
- Percentiles cover the 15 request(s) answered over the network
- 2xx: 11; 4xx: 1; 5xx: 3

## Findings
- [HIGH] 3 requests had similar durations (wait): 2 s to 2.01 s (504 x3); 504 responses are consistent with a gateway/proxy timeout …
- [HIGH] 3 5xx response(s) (504 x3) on 1 endpoint(s): POST api.example.test/v1/shipping/quote (3) …
- [MEDIUM] POST api.example.test/v1/shipping/quote was sent 4 times: failed 3 time(s) (504, 504, 504), then worked …

## Incidents (failed requests by endpoint and signature)
- 1 | HIGH | 3 of 4 | POST api.example.test/v1/shipping/quote | 504 | 2026-01-05T09:00:02.910+00:00 → 2026-01-05T09:00:07.108+00:… | 2 s to 2.01 s
- 2 | MEDIUM | 1 of 1 | GET cdn.example.test/img/item-3.jpg | 404 | 2026-01-05T09:00:00.514+00:00 | 27 ms

## Timeout clusters
- ~2 s | wait | 504 gateway timeout evidence | 3 | 2 s to 2.01 s | 2 ms | 504 x3 | POST https://api.example.test/v1/shipping/quote (3)

## Slowest Endpoints by Wait (TTFB, non-5xx responses)
| Endpoint Template | Count | Tail total | Tail wait (TTFB) | Tail net | Most time in |
|---|---|---|---|---|---|
| GET api.example.test/v1/recommendations | 1 | 620 ms (max, n=1) | 613 ms (max, n=1) | 5 ms (max, n=1) | Wait (TTFB) |
| POST api.example.test/v1/shipping/quote | 1 | 540 ms (max, n=1) | 533 ms (max, n=1) | 5 ms (max, n=1) | Wait (TTFB) |
```

Every output—terminal (default JVM triage view or `--full`), Markdown, brief, JSON, and the
desktop window—renders from the same `ReportView` and `RequestRecord` model so verdicts, counts,
timings, and log-correlation timestamps always agree.

### Options of `analyze`

| Option | Default | What it does |
| --- | --- | --- |
| `-o, --output FILE` | terminal | Write the report as Markdown to FILE. With `--brief`, writes the brief. |
| `--full` | off | Print all appendix and front-end sections in the terminal (default is the compact JVM triage view). |
| `--brief` | off | Compact Markdown summary, at most 5 KiB; leaves out front-end advice. |
| `--json FILE` | – | Also write the full report as JSON (schema version 1). URLs are redacted as in the report. |
| `--export-events FILE` | – | Also write one JSON event per request (JSON Lines), with UTC timestamps, path templates and no query strings. |
| `-t, --timezone ZONE` | as recorded | Show timestamps in `UTC`, `local` or an IANA zone such as `America/New_York`. |
| `--local-time` | off | Same as `--timezone local`. Cannot be combined with `--timezone`. |
| `--show-query` | off | Show query strings and fragments unredacted in the report and JSON (events still omit them). |
| `--expect STATUS:PATH_GLOB` | see below | Treat a response as normal, e.g. `--expect "401:/api/session"`; repeatable. `STATUS` is a code or a class like `3xx`. |
| `--no-default-expect` | off | Drop the built-in rules `401:/SASLogon/*`, `3xx:/SASLogon/*`, `404:*/favicon.ico`. |
| `--path-rule REGEX=NAME` | – | Group path segments that fully match REGEX as `{NAME}`; repeatable. UUIDs, numbers and long hex IDs are grouped automatically. |
| `--profile NAME` | compatibility | Choose compatibility, interactive, enterprise, reporting or custom. |
| `--wait-limits MS,MS,MS` | — | Required for custom. Three increasing warning, high and critical thresholds. |
| `--endpoint-wait GLOB=MS,MS,MS` | — | Repeatable path override. First matching templated path wins. Quote wildcards. |
| `--slow-ms MS` | 10000 | Slow endpoint: tail wait (TTFB) of non-5xx responses above this (p95; max when fewer than 20). |
| `--duration-exceeded-ms MS` | 30000 | Flag individual requests longer than this. |
| `--blocking-ms MS` | 5000 | Flag requests queued in the browser longer than this. |
| `--gap-ms MS` | 1000 | Report idle periods (nothing in flight) longer than this. |
| `--large-payload-bytes N` | 1048576 | Flag responses whose decoded body exceeds this. |
| `--large-request-body-bytes N` | 102400 | List request bodies larger than this. |
| `--redirect-chain-min-hops N` | 3 | Report redirect chains of at least this many hops. Unresolved cycles are suspects. Successful login round trips are allowed. |
| `--timeout-cluster-min N` | 3 | Minimum failed requests with similar durations to form a timeout cluster. |
| `--timeout-tolerance-pct P` | 2 | Maximum width of a timeout cluster, as a percentage of its shortest duration. |
| `--config-facts FILE` | – | `config_facts.json` from `sas-casefile config`, to name timeout settings with the same length as a cluster. |
| `-v, --verbose` | off | Show progress messages on stderr. |

Quote rules that contain `*` so the shell does not expand them.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Analysis completed, whatever the report found. |
| 1 | Internal error (a bug in HAR Analyze); the message says so. |
| 2 | Invalid command-line arguments. |
| 3 | The input could not be read, is not valid JSON, or is not a usable HAR. |
| 4 | A report or export could not be written. |
| 130 | Interrupted (Ctrl+C). |

## Reading the figures

| Term | Meaning |
| --- | --- |
| Queued | Time in the browser before the request could be sent (`blocked`). |
| DNS, Connect excl. TLS, TLS | Name lookup, connection setup excluding recorded TLS, and handshake. HTTP/3 uses QUIC and is excluded from TCP medians. |
| Wait (TTFB) | Time to the first response byte. It covers the network round trip, every proxy and the application; it is not server time alone. |
| Receive | Time receiving the body, including a server that streams as it produces. |
| Tail | p95 when there are at least 20 samples, otherwise the maximum. p99 is shown from 100 samples. JSON uses null below these thresholds. |
| Failed | A network error, or a 4xx/5xx response that no `--expect` rule matches. |
| Cancelled, blocked or not sent | Requests the browser itself cancelled or never sent (navigation, CSP, an extension). Informational, never failures. |
| Served locally | Answered by the browser cache or a service worker; excluded from latency figures and transfer totals. |
| Total duration | Sum of request durations. Concurrent requests overlap, so it can exceed the capture duration. |
| In progress | Clock time during which at least one request was open. Overlapping requests count once. |
| Alone | Clock time during which no other endpoint had a request open. |

Durations are shown in one style: `<1 ms`, `250 ms`, `1.51 s`, `1 min 0.4 s`. Sizes use
1024-based units: `512 B`, `1.5 KiB`, `5.0 MiB`. A `-` means the capture did not record
the value; nothing is ever shown as `0` when it was not measured as zero. In the JSON
report, statistics with no samples are `null`.

Network error categories: `connection_refused`, `connection_reset`, `empty_response`,
`truncated_response`, `timed_out`, `dns`, `tls`, `cors_rejected`,
`blocked_by_response_policy`, `proxy_tunnel`, `client_network_changed`,
`too_many_redirects`, `generic_failure`, `no_response` (status 0 with no reason
recorded) and `other`.

## Before you share a HAR file

> **A HAR file can contain passwords, session cookies, bearer tokens, API keys, form
> data and whole response bodies.** Treat it like a credential. Do not attach an
> unsanitised HAR to a ticket, chat or email.

HAR Analyze's reports hide query-string values and URL fragments, keep cookies and
session IDs out of the report, and copy only product names and versions, a proxy's
reason phrase, and Java class and frame names out of error pages. They still name your hosts,
paths and server addresses. The **HAR file itself** is the larger risk.

Chrome DevTools offers two exports, *Export HAR (sanitized)* and *Export HAR (with
sensitive data)*; prefer the sanitised one. To strip a HAR yourself, this
[jq](https://jqlang.org/) program removes cookies, authorisation and API-key headers,
query strings, posted data and response bodies, and keeps everything the timing and
failure analysis needs:

```bash
cat > sanitize.jq <<'EOF'
def scrub_headers: map(select(.name | ascii_downcase
  | IN("cookie", "set-cookie", "authorization", "proxy-authorization", "x-api-key",
       "x-auth-token", "x-csrf-token") | not));
.log.entries |= map(
  .request.headers |= scrub_headers
  | .response.headers |= scrub_headers
  | .request.cookies = [] | .response.cookies = []
  | .request.url |= sub("\\?.*$"; "")
  | .request.queryString = []
  | del(.request.postData.text, .request.postData.params)
  | del(.response.content.text)
)
| .log.pages |= ((. // []) | map(.title |= sub("\\?.*$"; "")))
EOF
jq -f sanitize.jq capture.har > capture-clean.har
```

Check the result before sharing (for example `grep -i -e cookie -e token capture-clean.har`).
Other headers your application uses for credentials must be added to the list. What a
sanitised file can no longer show: session-cookie and backend-route evidence (needs
`Cookie`/`Set-Cookie`), and which tier wrote an error page (needs the response body).

## Supported captures

HAR 1.2, and files that declare HAR 1.1 (the fields used are the same), from these browsers or from
Playwright and mitmproxy:

| Browser | Minimum version |
| --- | --- |
| Chrome | 158 |
| Microsoft Edge | 158 |
| Firefox | 141 |
| Safari (WebKit) | 26 |

Each tool records some things differently. HAR Analyze corrects for the differences below; what
cannot be corrected is under [Limits](#limits).

| Producer behaviour | How HAR Analyze handles it |
| --- | --- |
| Playwright records a failed request with status `-1` and `_failureText` | read as "no response" with that error |
| Chrome writes a negative `bodySize` when nothing was transferred | read as "not recorded" |
| Chrome records uploads with `bodySize: 0` and no `postData` | size taken from the request's `Content-Length` |
| Chrome puts the server port in `connection` | the socket ID in `_connectionId` is used instead |
| Playwright writes a made-up `ssl` time on plain HTTP and counts TLS twice in `time` on HTTPS | `ssl` ignored on HTTP, total recomputed (shown as a corrected duration) |
| mitmproxy records `connect` without TLS | TLS added back, so `connect` includes TLS as HAR 1.2 specifies |
| mitmproxy writes the compressed size in `content.size` | decoded size is `bodySize + content.compression` |
| Producers name the protocol `h2`, `http/2.0`, `HTTP/2.0`, `h3` … | shown as `HTTP/1.1`, `HTTP/2` or `HTTP/3` |
| Error texts differ: `net::ERR_*` (Chromium), `NS_*` (Firefox), English sentences (WebKit, mitmproxy) | mapped to one set of categories |

## Limits

- **Size and memory.** Files are streamed. A 950 MB capture with 6,900 entries was
  analysed in 2.9 s using 214 MB of memory (the previous whole-file loader needed 2.5 GB).
  Memory grows with the number of entries, not with the size of response bodies.
- **What is kept.** Response bodies are kept only for 4xx/5xx responses, up to 64 KiB
  each, to recognise error pages. Entries without a URL, start time or status (status
  must be 0 or 100–999) are skipped and counted in the capture notes.
- **What HAR files do not show:**
  - No producer records opaque-response blocking (ORB); the response appears as a normal 200.
  - Firefox (through Playwright) does not mark CORS rejections, and records a WebSocket over HTTP/2 as a plain `https` request.
  - Playwright does not mark responses made by a service worker, and its Chromium records a revalidated `304` as the cached `200`.
  - WebKit records redirect responses over HTTP/2 as `HTTP/1.1`.
  - A proxy such as mitmproxy cannot see a browser's CORS refusal and recorded a truncated body as a complete 200.
  - Chrome's HTTP/1.1 `bodySize` is one byte higher than the body sent; HAR Analyze uses `content.size`, `Content-Length` and `_transferSize` instead.
- **What a browser capture cannot tell you.** It shows the browser's view: it cannot
  establish GC pauses, thread exhaustion or database contention, and the status a proxy
  sent to the browser can differ from what the backend returned.
- **Display limits.** Tables show the first rows (for example 15 incidents and 20 hosts)
  and say how many were left out; `--json` contains everything.

## How accuracy is checked

We built a test website that keeps its own record of everything it sends, then visited
it with each supported browser, saved the browser's recording, and compared HAR
Analyze's report with the website's record. They matched on every request. The few
things a browser's recording leaves out are listed under [Limits](#limits).

## License

HAR Analyze is under the [MIT license](LICENSE): you may use, change and share it, including
commercially, as long as the copyright notice stays with it.

The Windows program also contains Python, Qt for Python (LGPL v3) and other open-source packages,
each under its own license. Their license texts are in `THIRD-PARTY-LICENSES.txt`, published
beside the program. If you pass the program on, pass that file and `LICENSE.txt` on with it.
