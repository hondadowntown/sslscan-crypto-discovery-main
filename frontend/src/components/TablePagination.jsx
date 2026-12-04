import React, { useEffect, useMemo, useState } from 'react';

export function usePagination(items, initialPageSize = 10) {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(initialPageSize);
  const total = (items || []).length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(page, totalPages);

  useEffect(() => {
    if (page > totalPages) setPage(totalPages);
  }, [page, totalPages]);

  const pageItems = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return (items || []).slice(start, start + pageSize);
  }, [items, safePage, pageSize]);

  return {
    page: safePage,
    setPage,
    pageSize,
    setPageSize: (nextSize) => {
      setPageSize(nextSize);
      setPage(1);
    },
    total,
    totalPages,
    pageItems,
  };
}

export default function TablePagination({
  page,
  totalPages,
  total,
  pageSize,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = [10, 20, 50],
}) {
  if (!total || total === 0) return null;

  const startIdx = (page - 1) * pageSize + 1;
  const endIdx = Math.min(total, page * pageSize);

  const pageNumbers = [];
  const windowStart = Math.max(1, page - 2);
  const windowEnd = Math.min(totalPages, windowStart + 4);
  for (let p = Math.max(1, windowEnd - 4); p <= windowEnd; p += 1) {
    pageNumbers.push(p);
  }

  return (
    <div className="pg-bar" role="navigation" aria-label="Table pagination">
      <div className="pg-info">
        Showing <strong>{startIdx}–{endIdx}</strong> of <strong>{total}</strong>
      </div>

      <div className="pg-controls">
        {onPageSizeChange && (
          <label className="pg-size-wrap">
            <span>Rows</span>
            <select
              value={pageSize}
              onChange={(e) => onPageSizeChange(Number(e.target.value))}
              aria-label="Rows per page"
            >
              {pageSizeOptions.map((opt) => (
                <option key={opt} value={opt}>{opt}</option>
              ))}
            </select>
          </label>
        )}

        <div className="pg-btns">
          <button
            type="button"
            className="pg-btn"
            disabled={page <= 1}
            onClick={() => onPageChange(page - 1)}
          >
            ← Prev
          </button>
          {pageNumbers.map((num) => (
            <button
              key={num}
              type="button"
              className={`pg-btn ${num === page ? 'active' : ''}`}
              onClick={() => onPageChange(num)}
              aria-current={num === page ? 'page' : undefined}
            >
              {num}
            </button>
          ))}
          <button
            type="button"
            className="pg-btn"
            disabled={page >= totalPages}
            onClick={() => onPageChange(page + 1)}
          >
            Next →
          </button>
        </div>
      </div>
    </div>
  );
}
