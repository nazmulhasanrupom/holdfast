// Which database an image holds. Only the last part of its name counts: supabase/postgres is one,
// postgrest/postgrest is not. The same lists make the shell function of the restore script.

// Containers that only talk to a database, or manage one.
const HELPERS = [
  '*exporter*', '*xtrabackup*', '*postgres-backup*', '*postgresql-backup*', '*mysql-backup*', '*mariadb-backup*',
  '*mysql-router*', '*proxysql*', '*pgbouncer*', '*pgpool*', '*pgadmin*', '*phpmyadmin*', '*pmm-client*', '*promscale*',
  '*-operator', '*-operator-*', '*_operator', 'postgres-meta', 'postgrest', 'postgrest-*',
];
const KINDS = [
  ['postgres', ['*postgres*', '*postgis*', '*timescale*', '*pgvector*']],
  ['mysql', ['*mysql*', '*mariadb*', '*percona*']],
];
// Last parts that say nothing by themselves, as in mysql/community-server: the part before counts too.
const PLAIN = ['server', 'community-server', 'enterprise-server'];

const matches = (globs, text) => globs.some((glob) => new RegExp(`^${glob.replaceAll('*', '.*')}$`).test(text));

function nameOf(image) {
  // The repository without its tag or digest.
  const parts = String(image ?? '').toLowerCase().replace(/@.*$/, '').replace(/:[^/]*$/, '').split('/');
  const last = parts.at(-1);
  return PLAIN.includes(last) || /^[0-9.]+$/.test(last) ? parts.slice(-2).join('/') : last;
}

export const isHelperImage = (image) => matches(HELPERS, nameOf(image));

/** 'mysql', 'postgres' or null. */
export function databaseKind(image) {
  const name = nameOf(image);
  if (matches(HELPERS, name)) return null;
  return KINDS.find(([, globs]) => matches(globs, name))?.[0] ?? null;
}

/** The containers of a server that are known to hold no database. info: servers.info. */
export const helpersOf = (info) =>
  new Set((info ? (JSON.parse(info).containers ?? []) : []).filter((c) => isHelperImage(c.image)).map((c) => c.name));

export const helpersFor = (db, serverId) => helpersOf(db.prepare('SELECT info FROM servers WHERE id = ?').get(serverId)?.info);

/** Whether a database id names one of these containers. */
export function isHelperId(id, helpers) {
  const [, where, ...rest] = id.split(':');
  return where === 'docker' && helpers.has(rest.join(':'));
}

/** db_kind <image in lower case, without tag>: prints postgres, mysql or nothing. */
export const DB_KIND_SH = `db_kind() {
  n=\${1##*/}
  case $n in
    ${PLAIN.join('|')}) u=\${1%/*}; n="\${u##*/}/$n" ;;
    *[!0-9.]*) ;;
    *) u=\${1%/*}; n="\${u##*/}/$n" ;;
  esac
  case $n in
    ${HELPERS.join('|')}) ;;
${KINDS.map(([kind, globs]) => `    ${globs.join('|')}) echo ${kind} ;;`).join('\n')}
  esac
}`;
