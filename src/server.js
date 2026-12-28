import path from 'node:path';

// node:sqlite still warns that it is experimental; keep the log clean.
const emitWarning = process.emitWarning;
process.emitWarning = (warning, ...rest) => {
  if (String(warning?.message ?? warning).includes('SQLite is an experimental')) return;
  emitWarning.call(process, warning, ...rest);
};

const { createApp } = await import('./app.js');

const dataDir = process.argv[2] ?? path.join(import.meta.dirname, '..', 'data');
const { app, close } = createApp({ dataDir });

const server = app.listen(8080, '0.0.0.0', (error) => {
  if (error) {
    console.error(`Could not listen on port 8080: ${error.message}`);
    close();
    process.exit(1);
  }
  console.log('Holdfast is listening on port 8080');
});

let stopping = false;
function stop() {
  if (stopping) return;
  stopping = true;
  let closing = null;
  const finish = () => {
    closing ??= close().finally(() => process.exit(0));
  };
  server.close(finish);
  server.closeIdleConnections();
  setTimeout(finish, 5000).unref();
}
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
