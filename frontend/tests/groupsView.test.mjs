// PAGE-028 Groups & Owners. Synthetic data only. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import {
  FIELDS, ownersOf, ownerState, fieldError, ownerRows, changeList, teamCounts, filterRows, summaryOf, mergedSettings, conflicts, orphanCount,
} from '../src/utils/groupsView.js';

const scopes = [{ id: 'a', application_name: 'ZZ Mail' }, { id: 'b', application_name: 'ZZ Web' }, { id: 'c', application_name: 'ZZ VPN' }];
const saved = { a: { team: 'Infra', business_owner: 'O', technical_owner: 'T', email: 'i@example.test' }, b: { team: 'Infra', technical_owner: 'TB' }, gone: { team: 'Old' } };

test('owners are read as stored; states are explicit', () => {
  assert.deepEqual(ownersOf({ settings: { owners: saved } }), saved);
  assert.deepEqual(ownersOf({ settings: {} }), {}); assert.deepEqual(ownersOf({ settings: { owners: [] } }), {});
  assert.equal(ownerState(saved.a), 'complete'); assert.equal(ownerState(saved.b), 'partial'); assert.equal(ownerState(undefined), 'none');
  assert.equal(ownerState({ team: '  ' }), 'none');
  assert.deepEqual(summaryOf(ownerRows(scopes, saved, {})), { total: 3, none: 1, partial: 1, complete: 1 });
});

test('edits: changed fields, errors and the batch list', () => {
  const rows = ownerRows(scopes, saved, { b: { business_owner: 'New B', email: 'bad' }, c: { team: 'Net' } });
  assert.deepEqual(rows[1].changed, ['business_owner', 'email']);
  assert.match(rows[1].errors.email, /Enter an email address/);
  assert.equal(rows[0].changed.length, 0);
  assert.deepEqual(changeList(rows).map((c) => `${c.name}|${c.label}|${c.from}|${c.to}`), ['ZZ Web|Business owner|empty|New B', 'ZZ Web|Contact email|empty|bad', 'ZZ VPN|Team / group|empty|Net']);
  assert.equal(fieldError('email', ''), ''); assert.equal(fieldError('email', 'x@example.test'), '');
  assert.match(fieldError('team', ' Infra'), /spaces at the start or end/);
  assert.match(fieldError('team', 'x'.repeat(201)), /at most 200/);
  const same = ownerRows(scopes, saved, { a: { team: 'Infra' } });
  assert.equal(same[0].changed.length, 0, 'typing the saved value back is not a change');
});

test('teams: unsaved teams are marked; filters follow edits', () => {
  const rows = ownerRows(scopes, saved, { c: { team: 'Net' } });
  assert.deepEqual(teamCounts(rows), [{ team: 'Infra', count: 2, saved: true }, { team: 'Net', count: 1, saved: false }]);
  assert.deepEqual(filterRows(rows, 'Net').map((r) => r.id), ['c']);
  assert.deepEqual(filterRows(ownerRows(scopes, saved, {}), '__none').map((r) => r.id), ['c']);
});

test('save merges only changed fields onto the server copy and keeps everything else', () => {
  const rows = ownerRows(scopes, saved, { b: { technical_owner: '', business_owner: ' New B ' }, c: { team: 'Net' } });
  const server = { theme_note: 'keep', owners: { ...saved, a: { ...saved.a, email: 'changed-by-other@example.test' } } };
  const out = mergedSettings(server, rows);
  assert.equal(out.theme_note, 'keep');
  assert.deepEqual(out.owners.gone, { team: 'Old' }, 'owners of scopes not in the list are kept');
  assert.equal(out.owners.a.email, 'changed-by-other@example.test', 'an unrelated change on the server is kept');
  assert.deepEqual(out.owners.b, { team: 'Infra', business_owner: 'New B' }, 'trimmed, and an emptied field is removed');
  assert.deepEqual(out.owners.c, { team: 'Net' });
  assert.equal(orphanCount(saved, scopes), 1);
});

test('conflicts: a field changed on the server since loading blocks the save', () => {
  const rows = ownerRows(scopes, saved, { c: { team: 'Net' } });
  assert.deepEqual(conflicts(rows, saved), []);
  assert.deepEqual(conflicts(rows, { ...saved, c: { team: 'Someone' } }), ['ZZ VPN: Team / group']);
  assert.deepEqual(conflicts(rows, { ...saved, a: { team: 'Other' } }), [], 'a change elsewhere is not a conflict');
});

test('nothing else in Zeno reads settings.owners (the page says so)', () => {
  const hits = [];
  const walk = (d) => { for (const f of readdirSync(d)) { const p = `${d}/${f}`; if (statSync(p).isDirectory()) { if (f !== 'node_modules') walk(p); } else if (/\.(js|jsx)$/.test(f) && /settings\??\.owners/.test(readFileSync(p, 'utf8'))) hits.push(p.replace(/.*\/(frontend|backend)\//, '$1/')); } };
  walk(new URL('../../backend/src', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
  walk(new URL('../src', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
  assert.deepEqual(hits.sort(), ['frontend/src/utils/groupsView.js']);
});

test('wiring: every input labelled with application + field, one PUT after a re-read, confirmation', () => {
  const src = readFileSync(new URL('../src/components/GroupsSettings.jsx', import.meta.url), 'utf8');
  assert.match(src, /<label htmlFor=\{id\} className="arx-sr">\{r\.name\} \{f\.label\}<\/label>/);
  assert.match(src, /<th scope="row" id=\{`grx-row-\$\{r\.id\}`\}>/);
  assert.match(src, /const fresh = await apiFetch\('\/api\/enterprise\/organizations'\);[\s\S]*const clash = conflicts\(rows, ownersOf\(current\)\);[\s\S]*apiFetch\(`\/api\/enterprise\/organizations\/\$\{org\.id\}`, \{ method: 'PUT', body: JSON\.stringify\(\{ settings: mergedSettings\(current\.settings, rows\) \}\) \}\)/);
  assert.match(src, /<ConfirmDialog title=\{`Save \$\{changes\.length\} owner change/);
  assert.doesNotMatch(src, /Shown on reports and used to route fixes/);
  assert.equal(FIELDS.length, 4);
  const admin = readFileSync(new URL('../src/pages/AdminConsolePage.jsx', import.meta.url), 'utf8');
  assert.match(admin, /function GroupsSection\(\{ ctx \}\) \{\n  return <GroupsSettings ctx=\{ctx\} \/>;/);
  const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(app, /section=\{tab === 'roles' \? 'users' : tab\}\n\s+savedScopes=\{savedScopes\}\n\s+scopesLoad=\{scopesLoad\}/);
});
