import { csvCell } from './cbomLibraryView.js';

// CSV of the rows that match search and filters, with every column (shown or hidden), so the file
// keeps all the data. Cells that a spreadsheet would run as a formula are kept as text.
export function rowsToCsv(columns, rows) {
  const header = columns.map((c) => csvCell(c.label || c.key)).join(',');
  const lines = rows.map((r) =>
    columns
      .map((c) => {
        const raw = c.exportValue ? c.exportValue(r) : r[c.key];
        const str = Array.isArray(raw) ? raw.join('; ')
          : raw === null || raw === undefined ? ''
            : typeof raw === 'object' ? JSON.stringify(raw) : String(raw);
        return csvCell(str);
      })
      .join(',')
  );
  return [header, ...lines].join('\n');
}

// Downloads rowsToCsv(columns, rows) as a file (browser only).
export function exportRowsCsv(filename, columns, rows) {
  const blob = new Blob([rowsToCsv(columns, rows)], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
