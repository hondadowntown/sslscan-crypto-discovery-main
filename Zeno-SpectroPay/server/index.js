// Local-only prototype server. Start: npm start
import {loadConfig} from './db.js';
import {openStore} from './store.js';
import {createApp} from './app.js';

const config = loadConfig();
const port = Number(process.env.PORT || 8765);

let store;
try {
  store = await openStore(config);
} catch (error) {
  console.error(`Unable to open MySQL database "${config.database}" at ${config.host}:${config.port} as ${config.user}: ${error.message}`);
  console.error('Check the MYSQL_* settings in .env (see .env.example).');
  process.exit(1);
}

const server = createApp(store).listen(port, '127.0.0.1', error => {
  if (error) {
    console.error(`Unable to start local server on port ${port}: ${error.message}. Set PORT to an available port.`);
    process.exit(1);
  }
  console.log(`ZENO: http://127.0.0.1:${port}`);
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, () => {
    console.log('\nZENO stopped. Your model is saved in MySQL.');
    server.closeAllConnections();
    server.close(() => store.close().finally(() => process.exit(0)));
  });
}
