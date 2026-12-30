// Local build for the main ZENO backend, which serves frontend/dist-app at /app/ and the API at /api/sp.
process.env.SP_OUT ||= 'frontend/dist-app';
process.env.SP_BASE ||= '/app/';
process.env.SP_API ||= '/api/sp';
await import('./build.mjs');
