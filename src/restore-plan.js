// What "Put everything back as it was" does. Pure: the manifest, the contents and the live facts go
// in, a list of steps with a plain sentence each comes out. The manifest is untrusted input.
import path from 'node:path';
import { manifestSites } from './restore-sites.js';

const NAME = /^[A-Za-z0-9_.][A-Za-z0-9_.-]*$/;
const DATABASE_IMAGE = /mysql|mariadb|percona|postgres|postgis|timescale|pgvector/;

export const isDatabase = (image) =>
  DATABASE_IMAGE.test(String(image ?? '').toLowerCase().replace(/@.*$/, '').replace(/:[^/]*$/, ''));
const under = (at, folder) => at === folder || at.startsWith(`${folder}/`);
const names = (items) => items.map((item) => item.name).join(', ');
const unique = (values) => [...new Set(values)];

/** {project, workingDir, files, services} when the app can start this project, else null. */
function composeProject(project, containers) {
  const workingDir = containers.find((c) => c.workingDir)?.workingDir;
  const listed = containers.find((c) => c.configFiles)?.configFiles;
  if (!NAME.test(project) || !workingDir?.startsWith('/') || !listed) return null;
  if (!containers.every((c) => c.service && NAME.test(c.service))) return null;
  const files = listed.split(',').filter(Boolean).map((file) => path.posix.resolve(workingDir, file));
  if (!files.length) return null;
  return { project, workingDir: path.posix.resolve(workingDir), files, containers };
}

/**
 * The plan on shared hosting: only the files and databases of the sites. Nothing there needs root
 * or Docker, and the rest of the machine belongs to the host.
 */
function sharedPlan(manifest, { folders = [], volumes = [], databases = [] }, live) {
  const sites = manifestSites(manifest);
  const roots = sites.flatMap((s) => (s.folder ? [s.folder] : []));
  const own = (at) => roots.some((root) => under(at, root) || at === `${path.posix.dirname(root)}/wp-config.php`);
  const placed = folders.filter((f) => own(f.name) || own(f.path));
  const siteDatabases = databases.filter((id) => id.startsWith('mysql:site:'));
  const rest = [
    ...folders.filter((f) => !placed.includes(f)).map((f) => f.name),
    ...volumes.map((v) => v.name),
    ...databases.filter((id) => !siteDatabases.includes(id)),
  ];
  const steps = [];
  if (placed.length) {
    steps.push({ kind: 'folders', text: `Put back the files of ${names(placed)} to the original place.`, folders: placed });
  }
  for (const id of siteDatabases) steps.push({ kind: 'database', text: siteStep(sites, id), id });
  const notes = rest.length ? [`Not put back on shared hosting, because it is not part of a site: ${rest.join(', ')}`] : [];
  const was = manifest?.server?.machineId;
  const sameMachine = was && live?.machineId ? was === live.machineId : null;
  return { sameMachine, checked: Boolean(live), warnings: [], notes, problems: [], steps };
}

function siteStep(sites, id) {
  const name = id.slice('mysql:site:'.length);
  const typed = sites.find((s) => s.name === name)?.database;
  const where = typed ? `the database ${typed} with its saved login` : 'the database named in its wp-config.php';
  return `Put the database of the site ${name} into ${where}. Tables that are not in the backup stay.`;
}

/** side: the folder that takes /etc on another machine. live is null when the server was not checked. */
export function planRestore(manifest, contents, live = null, { side = '/var/restore-<time>', shared = false } = {}) {
  if (shared) return sharedPlan(manifest, contents, live);
  const was = manifest?.server?.machineId;
  const sameMachine = was && live?.machineId ? was === live.machineId : null;
  const { folders = [], volumes = [], databases = [] } = contents;
  const containers = manifest?.containers ?? [];
  const ran = containers.filter((c) => c.running);
  const warnings = [];
  const notes = [];
  const problems = [];
  const steps = [];
  const step = (kind, text, more) => steps.push({ kind, text, ...more });

  if (!manifest) {
    notes.push('This backup has no description, so no container is started and the machine is unknown.');
  }
  const noDocker = Boolean(live) && !live.docker;
  const needsDocker = volumes.length || ran.length || databases.some((id) => id.includes(':docker:'));
  if (noDocker && needsDocker) warnings.push('Install Docker first, then check again.');
  if (live?.access === 'none') warnings.push('This login cannot act as root, so parts of this restore can fail.');

  const inEtc = (folder) => [folder.name, folder.path].some((at) => under(at, '/etc'));
  const aside = sameMachine ? [] : folders.filter(inEtc);
  const placed = folders.filter((folder) => !aside.includes(folder));
  if (placed.length) {
    step('folders', `Put back ${names(placed)} to the original place. The SSH keys that log in now stay.`, {
      folders: placed,
    });
  }
  if (aside.length) {
    step('aside', `Put ${names(aside)} into ${side}, not over the running /etc.`, { folders: aside, to: side });
    notes.push(
      `The old settings are in ${side}/etc. They were not put in place, because the network, disk and login settings of the old machine can lock you out. Copy only what you need.`,
    );
  }

  const dumps = (container) =>
    databases.filter((id) => id === `mysql:docker:${container}` || id === `postgres:docker:${container}`);

  if (noDocker) {
    if (volumes.length) problems.push(`Docker is not on this server, so these volumes were not restored: ${names(volumes)}`);
  } else {
    for (const { name, path: at } of volumes) {
      const users = containers.filter((c) => c.volumes?.includes(name) && isDatabase(c.image));
      if (users.some((c) => dumps(c.name).length)) {
        notes.push(`Volume ${name} is not put back: it is covered by the database copy.`);
      } else {
        const database = users.length > 0;
        const unused = database ? ', if no container uses it now' : '';
        step('volume', `Put back the volume ${name}${unused}.`, { name, path: at, database });
      }
    }
  }

  // Compose projects that ran. Projects that were stopped are left alone.
  const projects = [];
  const composed = new Map();
  if (!noDocker) {
    for (const project of unique(ran.map((c) => c.project).filter(Boolean))) {
      const own = ran.filter((c) => c.project === project);
      const found = composeProject(project, own);
      if (!found) {
        notes.push(`The project ${project} cannot be started by the app, because its files are not recorded.`);
      } else if (live && !live.compose) {
        problems.push(`The project ${project} was not started: Docker Compose is not on this server.`);
      } else {
        projects.push(found);
        for (const c of own) composed.set(c.name, c);
      }
    }
    if (live && !live.compose && ran.some((c) => c.project)) {
      warnings.push('Docker Compose is not on this server. Install it, then check again.');
    }
  }

  const now = (name) => live?.containers.find((c) => c.name === name);
  const starts = [];
  if (live && !noDocker) {
    for (const c of ran.filter((c) => !composed.has(c.name))) {
      if (!now(c.name)) notes.push(`Start it by hand: ${c.name} (${c.image ?? 'unknown image'})`);
      else if (!now(c.name).running) {
        const kind = dumps(c.name)[0]?.split(':')[0] ?? null;
        starts.push({ name: c.name, database: kind });
      }
    }
  }
  for (const { name, database } of starts) step('start', `Start the container ${name}.`, { name, database });

  for (const project of projects) {
    const wait = project.containers.flatMap((c) =>
      dumps(c.name).map((id) => ({ kind: id.split(':')[0], service: c.service, name: c.name })),
    );
    if (!wait.length) continue;
    const services = unique(wait.map((w) => w.service));
    step('compose-db', `Start the database of the project ${project.project} (${services.join(', ')}) and wait for it.`, {
      ...project,
      services,
      wait,
    });
  }

  const missingDocker = [];
  for (const id of databases) {
    const [kind, where, ...rest] = id.split(':');
    const container = rest.join(':');
    const engine = kind === 'mysql' ? 'MySQL' : 'PostgreSQL';
    if (where === 'site') {
      step('database', siteStep(manifestSites(manifest), id), { id });
    } else if (where === 'host') {
      step('database', `Restore ${engine} on the server.`, { id });
    } else if (noDocker) {
      missingDocker.push(container);
    } else if (composed.has(container)) {
      const { project, service } = composed.get(container);
      step('database', `Restore ${engine} in the container ${container}.`, { id, project, service });
    } else if (live && !now(container)) {
      problems.push(`${engine} was not restored. Start the container ${container} first, then restore the database.`);
    } else {
      step('database', `Restore ${engine} in the container ${container}.`, { id });
    }
  }
  if (missingDocker.length) {
    problems.push(`Docker is not on this server, so the databases of these containers were not restored: ${missingDocker.join(', ')}`);
  }

  for (const project of projects) {
    const inBackup = [project.workingDir, ...project.files].every((at) =>
      placed.some((f) => under(at, f.path) || under(at, f.name)),
    );
    step('compose-up', `Start the project ${project.project}${inBackup ? '' : ', if its files are on the server'}.`, project);
  }

  if (ran.length && !noDocker) {
    const list = ran.map((c) => ({
      name: c.name,
      project: composed.has(c.name) ? c.project : null,
      service: composed.has(c.name) ? c.service : null,
    }));
    step('check', `Check that these containers run again: ${names(list)}.`, { containers: list });
  }

  if (live) {
    for (const user of manifest?.users ?? []) {
      const home = `/home/${user.name}`;
      const restored = placed.some((f) => f.path === '/home' || under(f.path, home));
      if (restored && !live.users.some((u) => u.name === user.name)) {
        notes.push(`The user ${user.name} (uid ${user.uid}) owns files in a restored home but is not on this server. Create it with that uid.`);
      }
    }
  }

  return { sameMachine, checked: Boolean(live), warnings, notes, problems, steps };
}

/** What the archive has to hold for a plan. */
export function planItems({ steps }) {
  const of = (kind) => steps.filter((s) => s.kind === kind);
  return {
    folders: [...of('folders'), ...of('aside')].flatMap((s) => s.folders),
    volumes: of('volume').map(({ name, path: at }) => ({ name, path: at })),
    databases: of('database').map((s) => s.id),
  };
}
