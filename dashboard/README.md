# ZENO Executive Intelligence Dashboard | v0.10
A local, independently runnable ZENO v0.4 companion. No changes to the ACE app or its database are required. The dashboard uses the original ZENO wordmark and its own responsive enterprise design.

Priority describes the readiness shortfall, not actual risk severity: High priority below 60, Medium priority 60 to below 85, Low priority 85 or above (configurable thresholds). Evidence gates such as missing input and insufficient coverage are separate. Scoped synthetic fixtures still demonstrate blocked scores.

The Executive Overview defaults to six decision-oriented widgets: dynamic scope readiness, the eight-perspective segmented balanced scorecard, ten priority gauges, and three outcome metrics (business exposure, migration performance and regulatory assurance). The main 100-segment circular dial displays rounded percentage readiness; labels and RAG bands are derived from the current Sheet thresholds (not rounded values). Attention ranks evidence gaps first, then high and medium priority, with the lowest normalized readiness first within each group. Each half dial has raw-percentage needle and 100 inner ticks, with inverted RAG boundaries for lower-is-better measures; unavailable scores have no needle or lit ticks. The outcome metrics show a single large whole-number percentage and exactly 100 uniformly spaced thin bar segments, with no dials or secondary numbers. The main and attention dials, scorecard and metric values display rounded integers; percentage-only widget titles carry (%) while their numbers omit the symbol. Mixed-unit tables retain explicit units. Calculations, thresholds, ranking, evidence gates and exports retain original precision. Metric headings display the canonical model classification (KPI or KRI), including the executive attention dials and outcome measures. Aggregate readiness and perspective scores are composites, not individual KPIs or KRIs. Information indicators explain scope, metric meaning and ranking. The eight scorecard bars and three outcome bars illuminate sequentially from left to right. Motion runs at one-quarter of the original speed (1400 ms segment fade, 28 ms inter-segment delay, 3400 ms needle sweep). Digital readings count up from zero to their rounded values over the same animation window as the associated bar or dial; semicircle readings use the same easing curve as the needle. Withheld or zero readings remain static. Motion plays on initial load, scope change and refresh, respecting reduced-motion settings. Configure retains the optional diagnostics, layout recovery, and existing perspective layouts. No actual history or approved target is fabricated.

## Start on macOS
Extract the companion ZIP **inside your existing ZENO-v0.4 folder**, so `dashboard/server.mjs` exists. Node.js 18+ is required; no npm install is needed.

```bash
cd "/path/to/ZENO-v0.4/dashboard"
node server.mjs
```

Open **http://127.0.0.1:8787** in a browser. Alternatively double-click `Start-Dashboard.command` (macOS). Press Ctrl+C in the terminal to stop. Port 8787 is separate from the ACE application; override it with `ZENO_DASHBOARD_PORT=8790 node server.mjs` if needed.

## Pilot walkthrough
- Open Executive Overview. The default single-workspace dataset is a real evaluated snapshot of the Google Sheet's *synthetic* SpectroPay data, including 24 metrics, eight perspectives, 16/16 scored metrics ready, all eight perspectives scorable and a 61.2/100 weighted composite.
- Use the eight perspective views for filtered metrics and decision context; click any metric for its numerator/denominator, evidence counts, thresholds, source mapping and calculation eligibility.
- Use Sun/Moon to switch theme. Collapse the navigation. Configure allows drag reordering, arrow reordering, resizing by 12-column grid width, hiding and restoring widgets; Reset layout restores that profile's defaults. CISO, Board briefing and Migration review profiles remember their configurations separately in browser local storage. They are not authenticated user accounts yet.
- The scope selector includes two fictional Workspaces and six illustrative Focus Area fixtures. The Google Sheet lacks actual scoped observations; these demo fixtures are independently generated from the metric definitions and use the provisional thresholds. They deliberately show valid, missing and low-coverage outcomes. **They are not additive sub-populations of the Sheet aggregate.** The SpectroPay workspace snapshot remains authoritative for the pilot's model. Engagement is the client (Synthetic fintech client); SpectroPay is the assessed system/workspace. The current result is workspace-level, not an engagement roll-up. Future engagement aggregation must deduplicate shared assets/flows/implementations and recompute numerator/denominator evidence coverage and weighted scores across workspaces. The legacy raw source scope remains unchanged for lineage; the normalized UI and export scope identify the client and assessed workspace separately.
- The progress trend explicitly uses synthetic example history. Only the last point reflects the selected scope's current value. This is not historical evidence.
- Export CSV for Power BI/Excel (raw fractions for percentage fields), JSON for the current view and layout, or the evaluated source snapshot JSON. Print the current view using the browser print dialog. Exports include synthetic flags, evidence coverage/gate, source and scope; the JSON also identifies the synthetic trend.

## Manual refresh, no polling
The bundled `data/sheet-snapshot.json` is a snapshot of evaluated Google Sheets ranges from the connected Eternal Nexus workbook, including its row-2 field names. Until authenticated live access is configured, the Refresh button re-reads this local file. Replace the file with a newer compatible snapshot to refresh offline. The data bridge validates the source before swapping state. An invalid refresh preserves the last valid model and shows a stale warning.

### Enable live, manual Google Sheets refresh
The ChatGPT Drive connection is not an OAuth authorization for a standalone localhost application. Configure an independent **read-only** Google service account once:
1. In a Google Cloud project you control, enable Google Sheets API and create a dedicated service account. Follow your organisation's key policy; for this local prototype, if permitted, create a JSON service-account key and store it **outside** the ZENO source folder with appropriate local access protections. Do not upload it or commit it.
2. In Google Sheets, explicitly share the model with the service-account email as Viewer. You can keep the sheet Restricted; public link sharing is not needed. The app does not change permissions.
3. Launch the server in Terminal with the credential path:
   ```bash
   cd "/path/to/ZENO-v0.4/dashboard"
   export GOOGLE_APPLICATION_CREDENTIALS="/absolute/private/path/service-account.json"
   node server.mjs
   ```
   The default sheet ID is the ZENO Executive Intelligence Model v0.01. To use a compatible copy, also set `ZENO_SHEET_ID` to its actual spreadsheet ID.
4. Open Dashboard and click **Refresh**. The server obtains a scoped Sheets read-only OAuth access token and fetches evaluated values using the Sheets API. Tokens/keys stay server-side. A successful sync caches the last valid sheet response in a locally ignored file, `data/last-refresh.json`. Errors preserve the prior model. No auto polling or background refresh.

The live Google authentication path has been implemented but not exercised with an actual service-account credential in this development environment. Manual local refresh and data validation are tested.

## Architecture
- `model.mjs`: validated mapping from evaluated source rows to dashboard JSON, stable metric IDs, evidence gate and score. Google Sheets controls actual consolidated scoring; the server does not duplicate its formulas.
- `fixtures.mjs`: independent, synthetic scope-demo scenarios using the Sheet's metric contract and thresholds. Do not treat as discovered data or aggregate them into the Sheet model.
- `server.mjs`: loopback-only HTTP server, evaluated snapshot source adapter and optional authenticated read-only Sheets transport.
- `public/`: dependency-free UI, dark/light CSS, charts, drill-down, filters, layout configuration and exports.
- `tests/`: deterministic model and DOM-free render checks, plus browser automation test for use on an environment with Playwright + Chromium.

To run checks:
```bash
node tests/check-model.mjs
node tests/check-render.mjs
node tests/check-server.mjs
# Optional: CHROMIUM_PATH=/path/to/chromium python3 tests/check_ui.py
```
The interactive Chromium test could not run in the build environment because its installed launcher points to a missing browser executable. The model, server and DOM-free view/state tests are separate checks, not a substitute for browser visual acceptance.

## Integration boundary
No live discovery, database modifications, backend access or production user authentication is performed. The sample has synthetic inputs and provisional weights/thresholds, not a compliance or client-readiness assessment. Later, replace the scope-demo fixtures with a verified, deduplicated scope-aware backend model, backed by stable entity IDs and evidence. The sibling ACE application remains untouched.
