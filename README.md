<h1 align="center"><b>AI Phishing Detection &amp; Email Triage</b></h1>

<p align="center">
  <a href="https://github.com/CyberTitan1"><img src="https://img.shields.io/badge/GitHub-CyberTitan1-181717?logo=github&logoColor=white" alt="GitHub: CyberTitan1"></a>
  <a href="https://www.linkedin.com/in/enoch-abikenlu/"><img src="https://img.shields.io/badge/LinkedIn-Abikenlu%20Enoch-0A66C2?logo=linkedin&logoColor=white" alt="LinkedIn: Abikenlu Enoch"></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/Workflow-Local%20first-2E8B57" alt="Local-first workflow">
</p>

I built this defensive triage tool to make a suspicious email easier to investigate without immediately sending every sample to an external analysis service. It brings message clues, URLs, domains, and attached files together in one repeatable workflow—with readable console output and reports you can review afterward.

![Phishing email triage command-line demonstration](POC/phish_triage_command_execution.gif)

> [!NOTE]
> In this workspace, the runnable script is named `phish_triage.py`; the repository does not currently contain a file named `phish_triage_3.py`. Commands below use the filename that is present. The script's built-in help examples still show the older `phish_triage_3.py` name.

## Why this tool?

A phishing message rarely gives you just one clue. A sender can look almost right, a URL can hide behind a familiar-looking name, and a suspicious attachment may tell a different story than the email body. I wanted a practical way to review those clues together and keep the first pass under the analyst's control.

The tool follows a **two-stage workflow**:

1. **Triage locally first.** Review email headers and authentication signals, extract URLs and domains, perform bounded DNS/RDAP enrichment, and inspect attachments using available local parsers, keywords, and YARA rules.
2. **Enrich selectively.** After reviewing the first-pass reports, use `--vt`, `--gemini`, or both on the artifacts where external lookup or synthesis is useful.

This keeps VirusTotal and Gemini off the default path. On a large batch, that can help avoid unnecessary API usage, rate limits, quotas, and added latency. DNS and RDAP enrichment are network lookups, but VirusTotal requests and Gemini synthesis are optional.

> [!IMPORTANT]
> Triage results are investigative signals, not proof that an email is safe or malicious. Treat findings as a starting point for analysis, and follow your organization's handling procedures for suspicious files and links.

## What it checks

- **Email context:** message headers, sender and reply-path relationships, and available authentication information such as SPF-related signals.
- **URLs and domains:** extracted indicators and bounded DNS/RDAP enrichment to add context.
- **Attachments:** file-type and content checks, keyword matching, and available YARA rules. Optional parsers extend analysis for supported file formats and archives.
- **Risk reporting:** a local assessment with supporting findings, written to structured JSON and an HTML summary.
- **Console experience:** a centered blue/red `PHISH` banner, readable status and verdict coloring, and graceful `Ctrl+C` handling.

The banner and log styling are terminal-only. ANSI color codes are not added to JSON or HTML report contents. Color is disabled when the output is not a suitable terminal, `NO_COLOR` is set, or `TERM=dumb`.

### Keyword categories, scripting, and strings

For each staged attachment, the scanner extracts printable runs from raw bytes in two encodings:

- ASCII runs of at least **3 printable characters**.
- UTF-16LE runs of at least **3 printable characters**.

Duplicate extracted strings are removed before a case-insensitive keyword search. Up to **5,000 keyword hits per artifact** are retained, with a surrounding text snippet for review. Staged files also receive a SHA-256 hash and Shannon entropy calculation; entropy is considered high at **7.0 or above**. These are string and pattern checks, not execution or automatic decoding of every possible encoding.


Each hit is classified into one of three tiers:

| Tier | What it represents | Default attachment scoring |
|---|---|---|
| `high_signal` | Execution, LOLBin, download, obfuscation/evasion, persistence, credential-access, and macro auto-execution indicators. Examples include `powershell`, `-enc`, `mshta`, `rundll32`, `frombase64string`, and `document_open`. | Script extensions score **12 points per unique high-signal keyword, up to 2 keywords (24 max per script)**. LNK high-signal hits score **14 points per LNK**. Other files use the generic keyword weight of **2 per unique high-signal keyword, up to 2 (4 max per file)**. |
| `indicator` | Other configured terms not classified as high-signal or context-only. | **2 points per unique indicator, up to 3 (6 max per file)**. |
| `low_weight_context` | Broad terms such as `login`, `verify`, `invoice`, `password`, `account`, `urgent`, `payment`, or `shared document`. | **0 standalone attachment points**. A term can appear within an independently detected lure pattern, but the context-only keyword hit itself scores zero. |

The script extensions receiving the 12-point high-signal treatment are `.bat`, `.cmd`, `.hta`, `.js`, `.jse`, `.ps1`, `.psm1`, `.vbe`, `.vbs`, and `.wsf`. The LNK treatment applies to Windows shortcuts detected by the scanner. The broad context tier is intentionally not enough by itself to make an ordinary document or email risky.

YARA files are discovered from the current working directory and script directory, including their `yara_rules/` subfolders. The checked-in rules are `yara_rules/phishing_attachments.yar`, `yara_rules/phishing_lures_scripts.yar`, `yara_rules/loaders_stagers_injection.yar`, `yara_rules/ransomware_behavior.yar`, and `yara_rules/worm_propagation.yar`. Together they cover phishing attachments and scripts, credential forms, active PDFs, Office/ODF links and macros, loaders/stagers/injection, ransomware behavior, and worm propagation. A YARA match has a configured weight of **25**, but the scorer limits all YARA contributions to **5 points total for the batch**. Each compiled rule scan uses a **10-second** match timeout. YARA scanning requires `yara-python`.

### Header, authentication, and message checks

Messages are parsed as RFC 5322/MIME. Multipart bodies are walked recursively; `message/rfc822` parts are parsed as forwarded messages, and attached forwarded messages are also staged for artifact scanning. The nested-message traversal limit is **10 levels**.

The header pass:

- Retains and parses each `Received` header into clauses, including `from` and `by` hosts and IP literals. It classifies IP scope and can resolve up to **20 distinct `Received: from` hostnames** for additional source-IP context.
- Reads `Authentication-Results` values for **SPF, DKIM, and DMARC**, then compares those results with sender identity and a bounded live SPF evaluation.
- Compares `From`, display-name brand claims, `Reply-To`, `Return-Path`, and `Sender` domains. A display name without a usable sender address is treated as an identity anomaly rather than neutral alignment.
- Checks sender-domain shape and suspicious numeric suffixes; a DNS-unresolvable sender domain is treated as an identity signal only with the additional conditions enforced by the scorer.

Live SPF evaluation uses public sending IPs observed in `Received: from` clauses and supports `ip4`, `ip6`, `a`, `mx`, `include`, `redirect`, and `all`. It is deliberately partial and bounded to **10 DNS lookups** and **8 levels of recursion**; macro expansion, `ptr`, `exists`, and `exp` are unsupported. If DNS is unavailable or evaluation is inconclusive, that uncertainty is not treated as an SPF failure. The live SPF check requires `dnspython`. SPF/DKIM/DMARC failures in `Authentication-Results` use their method-specific weights. A live SPF failure is scored only when it is not inconclusive and the authentication results do not all pass; a DNS timeout or unsupported SPF mechanism is not converted into a failure point. A detected `Reply-To` mismatch remains an identity signal; `Return-Path` mismatch points can be suppressed for inconclusive live SPF, a verified relay, or the newsletter-routing exception.

### Social-engineering lure analysis

The lure analyzer examines the primary message's subject, display name, and text/HTML body. It looks for urgency and deadlines, value or financial claims, account/wallet security notices, unauthorized-login language, instructions to create a wallet or move funds, external support handles, action opportunities, sender/context mismatches, and mixed-script words.

Examples of the specific combinations include crypto/token/USDT/airdrop/bonus/reward claims; wallet or account compromise/security language; transfer or balance instructions; and, when a security/account/wallet notice is present, Telegram `t.me/...` links or `@...support` / `@...help` handles. A value by itself is not a completed lure: a numeric-value match requires a currency or rate symbol within the local text context, and a financial-claim pattern pairs a claim/action phrase with a crypto, token, reward, or similar term. A standalone bare number does not match the value rule. Subrules contribute to the risk score only when the overall lure trigger conditions are met.

The lure subrules contribute these points to a single lure evidence group:

| Lure signal | Points |
|---|---:|
| Value/topic match without a financial-claim phrase (when part of an overall triggered lure) | 3 |
| Financial crypto/token/reward/deposit claim | 5 |
| Wallet security or compromise notice | 5 |
| Account security or unauthorized-login notice | 5 |
| Wallet creation or fund/balance transfer instruction | 6 |
| External chat-support handle in a security-related notice | 5 |
| Urgency/deadline language | 3 |
| Action opportunity, such as a link or HTML action | 3 |
| Sender/context mismatch | 5 |
| Mixed-script text in a token | 8 |
| Lure structure combo | 3 |

The action signal is based on HTML anchors, buttons, or form actions, or on plain-text links if there are no HTML action elements. A combo can add **3 points** when action co-occurs with topic, urgency, identity/context, or mixed-script signals, or when wallet-security/fund-transfer/external-support indicators form the defined wallet combo. The scorer sums triggered subrules and combos into one `lure_social_engineering` finding, capped at **18 points**. A generic topic-only message is capped at **2**, and an action-only signal at **1**. Authenticated, aligned senders are capped at **2 lure points** unless the code's strong-lure combinations apply. The `lure_social_engineering` default weight is **0** because its actual points are supplied by this capped group calculation.

### URL structure and DNS/RDAP enrichment

Extracted HTTP(S) URLs are inspected without rewriting their source value. Host and URL checks include:

- Punycode/IDN labels, mixed writing systems, confusable characters, and protected-brand tokens embedded in lookalike hostnames.
- IP-literal hosts, userinfo before `@`, invalid or non-standard ports, and deep subdomains (**6 or more hostname labels**).
- Redirect-style query parameters (`url`, `redirect`, `redirect_url`, `return`, `returnurl`, `next`, `continue`, `target`, `dest`, `destination`, `redir`, `callback`, and `goto`); a redirect finding requires a parseable target on a different organizational domain.
- Suspicious query patterns: a query longer than **500 characters**, encoded `%25`, `%2f`, `%3a`, `%40`, `%3d`, or `%26` delimiters, script/executable terms, or an opaque value of at least **64 characters**. Query parsing is capped at **200 fields**.
- Downloadable path extensions `.exe`, `.scr`, `.js`, `.hta`, `.msi`, `.iso`, `.lnk`, `.ps1`, and `.zip`.

The local identity check also compares display-name/brand tokens with the sender's organizational domain. For URLs, a protected brand token appearing as a compound or affix on an unrelated registrable domain is surfaced as a lookalike even if the full hostname is not edit-distance-close to the brand.

DNS and RDAP enrichment is bounded and cached during a batch. For corroboration scoring, `NXDOMAIN` on relevant A/AAAA/MX lookups, or `SERVFAIL` with no successful A/AAAA/MX lookup, on the sender or an external target domain can add **5 points per distinct organizational domain**, up to **3 domains**, only when strong lure or other phishing indicators are already present. A resolver timeout alone is not this corroborating signal. RDAP registration dates add a recent-domain indicator when a domain is less than **30 days** old.

### Attachment, container, and embedded-object inspection

The scanner identifies common signatures for PE/DOS executables, PDFs, ZIP/RAR/7-Zip archives, Windows LNK shortcuts, OLE compound documents, ELF executables, PNG/JPEG images, and RTF documents. Script extensions recognized for file-type labeling are `.ps1`, `.psm1`, `.vbs`, `.vbe`, `.js`, `.jse`, `.hta`, `.bat`, `.cmd`, and `.wsf`. Unrecognized file types still receive byte-string, keyword, entropy, and available YARA checks.

**Office and OpenDocument files:** the recognized extensions are Word `.doc`, `.dot`, `.docx`, `.docm`, `.dotx`, `.dotm`; Excel `.xls`, `.xlt`, `.xlsx`, `.xlsm`, `.xltx`, `.xltm`, `.xlam`; PowerPoint `.ppt`, `.pot`, `.pptx`, `.pptm`, `.potx`, `.potm`; and ODF `.odt`, `.ott`, `.ods`, `.ots`, `.odp`, `.otp`. OOXML/ODF ZIP contents are inspected for `vbaProject.bin`, macro-enabled extensions (`.docm`, `.dotm`, `.xlsm`, `.xltm`, `.xlam`, `.pptm`, `.potm`), suspicious strings, and external targets in `.rels` relationships or `xlink:href` attributes. ODF script and external-link patterns are also covered by the local YARA rules. ZIP members—including embedded objects—are staged and scanned recursively under the same archive limits.

**PDFs:** the direct PDF token check flags exactly `/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, and `/URI`. The local YARA PDF rule also checks combinations of JavaScript, open-action, additional-action, and launch indicators. Tokens such as `/EmbeddedFile`, `/RichMedia`, `/AcroForm`, and `/XFA` are not in the direct `PDF_TOKENS` list.

**Executables and shortcuts:** when available, `pefile` parses PE headers, sections, section entropy, and import DLL names; `signify` checks Authenticode status. `LnkParse3` attempts a structured LNK parse, while the raw shortcut bytes are independently scanned for printable strings and keyword hits. A high-signal LNK keyword finding is weighted separately from ordinary file hits.

**Archives and protected containers:** ZIP, RAR, and 7-Zip members are queued for recursive inspection; encrypted PDFs and OLE Office documents can also be decrypted to temporary staging for follow-up scans when their optional parser is available. Archive expansion stops adding members at **1,000 staged files** (root attachments are staged first), each extracted member is limited to **100,000,000 uncompressed bytes**, and total extracted content is limited to **250,000,000 uncompressed bytes**. Office/ODF inspection separately examines up to **1,000 entries per container**, with the same per-member and per-container total byte limits. Recursive archive expansion is limited to **2 nested archive levels**. Interactive password prompts allow up to **3 attempts**. Non-interactive runs leave protected contents uninspected rather than prompting. RAR extraction depends on the optional `rarfile` module and an available extraction backend. Encrypted containers are recorded as findings; staging directories are cleaned up after processing.

An archive member is considered risky by its final extension when it is one of `.ade`, `.adp`, `.bat`, `.chm`, `.cmd`, `.com`, `.cpl`, `.dll`, `.exe`, `.hta`, `.img`, `.iso`, `.jar`, `.js`, `.jse`, `.lnk`, `.msi`, `.msp`, `.ocx`, `.ps1`, `.psm1`, `.reg`, `.scr`, `.sct`, `.sys`, `.vbe`, `.vbs`, `.wsf`, or `.wsh`.

**Filename anomalies:** names are checked for non-ASCII or Unicode format/control characters, repeated Unicode padding (the same non-ASCII character repeated at least 4 times), and a recognized apparent extension (`.pdf`, `.doc`/`.docx`, `.xls`/`.xlsx`, `.ppt`/`.pptx`, `.jpg`/`.jpeg`, `.png`, `.txt`, or `.rtf`) before a risky final extension. These checks do not treat every ordinary multi-dot filename as suspicious.

## Scoring and corroboration model

The risk score is an evidence-weighted **0–100** scale, not a probability:

| Score | Verdict |
|---:|---|
| 0–5 | `LOW RISK` |
| 6–34 | `SUSPICIOUS` |
| 35–100 | `HIGH-RISK PHISHING` |

The score breakdown contains the evidence, its points, and—where applicable—its signal group. These are the current default weights in `DEFAULT_WEIGHTS`; some findings apply a multiplier or a stricter cap described below.

| Evidence group | Default weights |
|---|---|
| Authentication / identity | `spf_fail` **14**; `dkim_fail` **12**; `dmarc_fail` **16**; `spf_dns_fail` **12**; `spf_auth_conflict` **6**; `reply_to_mismatch` **9**; `return_path_mismatch` **5**; `display_name_domain_mismatch` **10**; `sender_domain_invalid` **8**; `external_link_with_identity_mismatch` **4**. |
| URL / infrastructure | `dns_lure_corroboration` **5**; `url_punycode` **4**; `url_mixed_scripts` **10**; `url_confusable` **6**; `url_identity_lookalike` **12**; `url_ip_literal` **9**; `url_userinfo` **8**; `url_nonstandard_port` **5**; `url_deep_subdomain` **2**; `url_redirect_parameter` **4**; `url_download_extension` **5**; `url_suspicious_query` **3**; `url_invalid` **3**. |
| Reputation | `recent_domain` **8** when younger than 30 days. |
| Lure subrules | `lure_topic` **3** (or **5** for a financial claim); `urgency_deadline` **3**; `action_prompt` **3**; `context_mismatch` **5**; `lure_structure_combo` **3**; `mixed_script_text` **8**; `lure_social_engineering` default **0**. Subrule points are combined into the separately capped lure group described above. |
| General attachment checks | `risky_archive_member` **12**; `encrypted_archive` **7**; `suspicious_filename` **8**; `keyword_hit` **2**; `lnk_keyword_hit` **14**; `script_lolbin_hit` **12**; `pdf_active_token` **8**; `unsigned_pe` **12** for signature status `not_signed`, `invalid`, `untrusted`, `bad_signature`, `hash_mismatch`, `expired`, or `failed` (when signature checking is available); `pe_parse_error` **5** (not for the missing optional `pefile` module); `high_entropy` **5** at Shannon entropy **7.0 or above**; `yara_hit` **25** before the global YARA cap. |
| Office / ODF | `office_macro_project` **18**; `office_macro_enabled_extension` **2** without a detected project; `office_external_relationship` **6** per target, capped at **18**; `office_suspicious_keyword` **3** base weight; `office_active_content` **4**. |
| Optional VirusTotal | `vt_malicious` **35**; `vt_suspicious` **16**; `vt_url_malicious` **7**; `vt_url_suspicious` **4**. Detection-count multipliers and caps apply as described below. |
| Zero-point context | `public_ip_in_message` **0**; `from_received_mismatch` default **0**. These do not independently raise the score. |

The implemented per-finding limits matter as much as the base weights:

- General high-signal and medium keyword hits are deduplicated by keyword per file and use the per-file caps in the keyword table. Script and LNK indicators use their own weights.
- YARA findings contribute no more than **5 points across the batch**. Office suspicious keywords use up to 3 unique terms; high-signal Office hits score **3 per term (9 max)**, while other Office indicators score **up to 3 total**.
- URL evidence is limited to **3 findings per mapped URL weight**, except suspicious-query evidence is limited to **1**. Identity-lookalike URL findings are deduplicated by registrable domain. Non-public IP-literal URLs are reduced to at most **1 point**. With fully passing authentication and a verified Return-Path SPF relationship, deep-subdomain, suspicious-query, and redirect findings are each reduced to at most **1 point**.
- External destinations paired with identity/authentication failures are counted for up to **3 distinct hosts**. Sender-domain invalidity can be triggered by an invalid domain shape, a leading organizational label ending in at least **4 digits**, or no A/AAAA/MX records with an NXDOMAIN result (or a display-name mismatch when all relevant DNS outcomes are definitive no-record results). A recent domain is one with an RDAP age from **0 through 29 days**.
- VT file scores use up to 2 engine detections: malicious **35 × detections, capped at 60**; suspicious **16 × detections, capped at 32**. VT URL scores use up to 3 detections: malicious **7 × detections, capped at 21**; suspicious **4 × detections, capped at 12**.
- DNS lure corroboration is **5 per qualifying domain root**, capped at 3 roots. Confirmed unresolved DNS is only corroboration when paired with relevant lure/phishing evidence; a timeout alone does not qualify.

The scorer sums the evidence, then applies corroboration caps across six groups: `auth`, `identity`, `url_infra`, `attachment`, `reputation`, and `lure`. With evidence from **three or more groups**, the cap is 100. With **two groups**, the cap is 34 unless a high-severity indicator lifts it to 100. With **one group**, the cap is 5 unless a high-severity indicator lifts it to 100. High-severity indicators include URL userinfo, mixed-script/confusable/lookalike URLs, risky archive members, Office VBA projects, YARA matches, malicious VirusTotal file/URL results, mixed-script display-name/text evidence, and a DKIM/DMARC failure corroborated by identity evidence. Lifting a cap does not add points: the raw weighted score must still reach 35 for a high-risk verdict.

## Project files

```text
.
├── phish_triage.py       # CLI entry point in this workspace
├── cli_ui.py             # Console banner, coloring, and formatting helpers
├── requirements.txt      # Pinned optional analysis dependencies
├── artifacts/            # Default input directory for EML files
├── config/
│   └── lolbins.txt       # Local keyword configuration
├── yara_rules/           # Local YARA rule files
└── POC/                  # Demonstration GIFs
```

The script also discovers YARA files under the `yara_rules/` directory. `requirements.txt` pins the optional DNS, YARA, PE, Authenticode, LNK, PDF, RAR, 7-Zip, and encrypted-Office analysis packages used by the implemented checks. The report records which optional modules are available at runtime. RAR extraction may also require a compatible external extraction backend.

## Get started

### 1. Create a virtual environment

From the project directory, create and activate a virtual environment.

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

**Linux / macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Python 3.10 or newer is required. The core workflow uses Python's standard library, while `requirements.txt` installs the optional packages needed for the extended checks. Check the report's `tooling.optional_modules` section and runtime messages to see which modules were available for a run.

### 2. Add email samples

Place `.eml` files in the `artifacts/` directory, or pass a specific EML file or input directory as the positional argument. When no path is supplied, the tool reads `./artifacts` relative to the current working directory. Directory input is a flat batch.

### 3. Run the default batch

```powershell
python .\phish_triage.py
```

```bash
python ./phish_triage.py
```

The default run starts local triage without VirusTotal or Gemini prompts. Encrypted or password-protected attachments may still prompt for a password during interactive analysis.

### 4. Review the reports

For each processed message, the tool writes a JSON report under `reports/json/` and an HTML summary under `reports/html/`. The HTML summary can include Gemini synthesis when available; otherwise, it provides a local fallback summary. Reports are written as normal report data, separate from terminal styling.

![Phishing triage JSON report demonstration](POC/phish_triage_json_view.gif)

## Optional second-stage analysis

### VirusTotal: `--vt`

Opt in to VirusTotal mode selection explicitly:

```powershell
python .\phish_triage.py --vt
```

Set `VIRUSTOTAL_API_KEY` in the environment or provide a key at the secure interactive prompt. In an interactive terminal, the mode prompt offers:

- `0` — skip VirusTotal
- `1` — file-hash lookups and submission of locally flagged URLs for scanning
- `2` — the same lookups and URL scans, plus a separate consent prompt for eligible file uploads

VirusTotal may visit submitted URLs and add them to its shared dataset. Consider your organization's data-handling requirements before enabling this option.

### Gemini: `--gemini`

Enable Gemini report correlation when you want an additional synthesis:

```powershell
python .\phish_triage.py --gemini
```

Provide `GEMINI_API_KEY` through the environment or, in an interactive terminal, use the secure key prompt. Without a key, Gemini synthesis is skipped; the normal local triage and report flow remains available.

To request an additional Gemini report copy in HTML or text, use `--gemini-out` with an accepted output extension:

```powershell
python .\phish_triage.py --gemini --gemini-out .\review-summary.html
```

### Compact JSON: `--compact-json`

Reduce repeated report data and omit raw extracted attachment strings from the JSON report:

```powershell
python .\phish_triage.py --compact-json
```

This changes JSON compaction only; console styling remains separate from the report payload.

### Other useful options

- `--json-out PATH` — also write a JSON copy to the supplied path. Batch runs add a unique filename.
- `--gemini-out PATH` — save an available Gemini report copy as `.html`, `.htm`, or `.txt`; this option requires `--gemini`.
- `-h` or `--help` — show the tool's detailed workflow, options, and runtime behavior.

![Phishing triage help command demonstration](POC/pishin_triage_help_command.gif)

For the full, current option descriptions:

```powershell
python .\phish_triage.py --help
```

```bash
python ./phish_triage.py --help
```

## Development challenges and design choices

- **DNS and RDAP aren't guaranteed to respond quickly.** Network enrichment can encounter timeouts, missing records, or resolver failures. The project uses bounded lookup behavior and treats unavailable enrichment as uncertainty rather than letting a transient lookup failure stand alone as a verdict.
- **External APIs have quotas and privacy trade-offs.** VirusTotal and Gemini are opt-in so analysts can complete the first pass before deciding which samples justify external requests. URL scans and file uploads are not interchangeable; file upload has its own consent step in the interactive workflow.
- **Pretty terminal output must not leak into reports.** ANSI escapes can make JSON or HTML awkward to parse and read. The separate `cli_ui.py` helper styles console streams while reports retain plain content.
- **Interruptions should be uneventful.** A `Ctrl+C` during analysis should stop cleanly, return the conventional interruption status, and allow existing prompt and temporary-staging cleanup to run instead of dumping a Python traceback.
- **Large or nested artifacts need careful handling.** Local file checks are kept distinct from external lookups, and temporary staging is cleaned up through the processing flow.

## Questions & Answers

### Does a normal run contact VirusTotal or Gemini?

No. VirusTotal is skipped by default, and Gemini runs only when `--gemini` is provided. Default triage can still perform DNS/RDAP enrichment.

### Do I have to scan the entire `artifacts/` folder?

No. Pass one `.eml` file or a directory path to focus the run:

```powershell
python .\phish_triage.py .\artifacts\phish_pdf.eml
```

### Why are some attachment checks unavailable?

Some file formats rely on optional Python modules. Check `tooling.optional_modules` in the JSON report and the runtime output; install the corresponding optional dependency if you need that parser.

### Does `--compact-json` change the HTML report?

It compacts the JSON output by deduplicating report data and omitting raw extracted attachment strings. It does not enable console styling in reports or change the HTML output path.

### What happens if I press `Ctrl+C`?

The CLI reports an interruption and exits with status `130`. Existing cleanup paths are allowed to run.

### Is this a detonation sandbox?

No. This is a triage and static-inspection workflow. Use a properly isolated analysis environment and your organization's procedures when deeper behavioral analysis is required.

## Author

**Abikenlu Enoch** · [@Eximius](https://github.com/CyberTitan1)

- GitHub: [CyberTitan1](https://github.com/CyberTitan1)
- LinkedIn: [Abikenlu Enoch](https://www.linkedin.com/in/enoch-abikenlu/)

If this project helps your workflow, feel free to explore the code, adapt the triage process to your environment, and share feedback.
