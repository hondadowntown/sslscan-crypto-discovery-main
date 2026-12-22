// Builds backend/worker-bundle.tar.gz from the worker folder, so a server that
// only has the backend can still hand out the scanner. Run: npm run pack-worker
import { writePrebuiltBundle } from '../src/services/workerBundle.js';

const { file, fileCount, bytes } = writePrebuiltBundle();
console.log(`Wrote ${file} (${fileCount} files, ${Math.round(bytes / 1024)} KB).`);
