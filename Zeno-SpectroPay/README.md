# ZENO v0.4 | Local prototype (React + Node + MySQL)

## Start
Requirements: Node 22.12 or newer and MySQL 8.0.

    npm ci
    copy .env.example .env      (macOS/Linux: cp .env.example .env)

Put your MySQL account in .env. The database named there is created on first start, so the account needs permission to create it. Then:

    npm run build
    npm start

Open http://127.0.0.1:8765. Control+C stops the server.

To bring over an existing SQLite workspace, run this once before the first npm start, while the MySQL database is still empty:

    npm run migrate                              (copies data/zeno.sqlite3)
    npm run migrate -- "path/to/zeno.sqlite3"    (copies another file)

The SQLite file is only read. Attachments and snapshots are copied with the model. A database that already holds ZENO data is never overwritten.

For a backup, use mysqldump --single-transaction --hex-blob --databases zeno. JSON export does not include attachment bytes. Use one database per engagement.

## Layout
- frontend/ React and TypeScript application.
- server/ Node (Express) API: model.js (validation and exports), journal.js (history and authoring rules), archnizant.js (reference meta-model), store.js and schema.sql (MySQL).

## Five-minute walkthrough
1. In Workspaces & Focus Areas, name the engagement and add consultant profiles. The top-right selector changes the local profile. Original scopes become Focus Areas under the original workspace. Existing active legacy sessions pause and retain their links. Find older records under Entire engagement. Start a new Firewalk to continue.
2. Choose a workspace and Focus Area. New systems start with a General area. Edit it with the pencil. Composite workspaces include referenced systems in workspace registers and architecture. Their ACE canvases store additional relationships, reusing elements as needed.
3. Open ACE. Show source if required. Start Firewalk or click an element to start automatically. Name the objective and check the selected sources. They attach to newly created elements and flows. For existing records, explicitly add new supporting evidence. Saved edits persist immediately, even before the Firewalk ends.
4. Use Complete & Start Next for another investigation of the same area. This retains sources and canvas state. Adjust the advisory thresholds beside the live counters. Duration is wall time until paused or completed, including time away. Pause before leaving. Each profile can have one active Firewalk. Planned sessions start via Resume in the Journal.
5. Use History to isolate contributions, read changes, inspect a completion snapshot or reopen a session. Highlight and Isolate use current objects. At completion shows a historical canvas. Cumulative returns to editing. Archive retains the contributions. Invalidate flags them for manual review. Reversal only applies to eligible architectural edits, with a preview and dependency checks. It retains the journal, questions and observations. Back up before reversal or merging.
6. Reuse shared components with Link existing. Review & questions surfaces identical names for manual assessment. Only merge confirmed duplicates. Differing attributes require manual resolution. A merge redirects links, preserving prior snapshots. Registers and Architecture have area, workspace and engagement views. CSV includes all Firewalks in the selected geographic or logical range. Baselines and Model JSON are engagement-wide.

## Boundaries
This is a local single-user application. Profiles are attribution labels, not access controls. No simultaneous collaborative editing, encryption layer, automatic inventory reconciliation, completeness scoring, live scans or AI extraction. Use synthetic or appropriately protected data. Revision conflicts require reloading. Keep .env and database backups out of shared folders. Older historical summaries may lack detailed changes.

## Source development
npm run check, npm test, npm run test:ui, npm run build. npm test creates and drops its own zeno_test_* databases, using the MySQL account in .env. npm run dev rebuilds before starting. Internal scope IDs are retained for compatibility.
