// One schedule per server for backups and one per target for security checks, run by croner.
import { randomInt } from 'node:crypto';
import { Cron } from 'croner';

export const FREQUENCIES = ['daily', 'weekly', 'monthly'];
export const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

const TIME = /^([01]\d|2[0-3]):([0-5]\d)$/;
// A scheduled check waits a random time up to this, so that many do not start in the same second.
const SPREAD_MS = 10 * 60_000;

function knownTimezone(timezone) {
  if (!timezone || timezone.length > 64) return false;
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: timezone });
    return true;
  } catch {
    return false;
  }
}

/** Checks the form fields. Returns { schedule } or { error }. */
export function checkSchedule({ enabled, frequency, weekday, day, time, timezone }) {
  const whole = (value, low, high) => /^\d{1,2}$/.test(value ?? '') && Number(value) >= low && Number(value) <= high;
  if (!FREQUENCIES.includes(frequency)) return { error: 'Choose daily, weekly or monthly.' };
  if (frequency === 'weekly' && !whole(weekday, 0, 6)) return { error: 'Choose a weekday.' };
  if (frequency === 'monthly' && !whole(day, 1, 28)) return { error: 'Enter a day of the month from 1 to 28.' };
  if (!TIME.test(time ?? '')) return { error: 'Enter a time as hours and minutes, for example 03:30.' };
  if (!knownTimezone(timezone)) return { error: 'Enter a time zone name, for example Europe/London.' };
  return {
    schedule: {
      enabled: Boolean(enabled),
      frequency,
      weekday: whole(weekday, 0, 6) ? Number(weekday) : 1,
      day: whole(day, 1, 28) ? Number(day) : 1,
      time,
      timezone,
    },
  };
}

export function toCron({ frequency, weekday, day, time }) {
  const [, hour, minute] = TIME.exec(time);
  const at = `${Number(minute)} ${Number(hour)}`;
  if (frequency === 'weekly') return `${at} * * ${weekday}`;
  if (frequency === 'monthly') return `${at} ${day} * *`;
  return `${at} * * *`;
}

/** One timer per id. read gives the saved schedule as JSON, run is what a due time does after delay(). */
function timers({ what, read, run, delay = () => 0 }) {
  const jobs = new Map();
  const waiting = new Map();

  function remove(id) {
    jobs.get(id)?.stop();
    jobs.delete(id);
    clearTimeout(waiting.get(id));
    waiting.delete(id);
  }

  function due(id) {
    const ms = delay();
    if (!ms) return run(id);
    clearTimeout(waiting.get(id));
    const timer = setTimeout(() => {
      waiting.delete(id);
      run(id);
    }, ms);
    waiting.set(id, timer);
    timer.unref?.();
  }

  /** Reads the saved schedule and replaces the timer. */
  function apply(id) {
    remove(id);
    try {
      const saved = read(id);
      const schedule = saved ? JSON.parse(saved) : null;
      if (!schedule?.enabled) return;
      const options = { timezone: schedule.timezone, catch: true, unref: true };
      jobs.set(id, new Cron(toCron(schedule), options, () => due(id)));
    } catch (error) {
      console.error(`Could not schedule ${what} ${id}: ${error.message}`);
    }
  }

  return {
    apply,
    remove,
    next: (id) => jobs.get(id)?.nextRun() ?? null,
    job: (id) => jobs.get(id) ?? null,
    stop: () => [...jobs.keys()].forEach(remove),
  };
}

export function createScheduler({ db, backups, scans, scanOptions }) {
  const servers = timers({
    what: 'server',
    read: (id) => db.prepare('SELECT schedule FROM backup_settings WHERE server_id = ?').get(id)?.schedule,
    run(id) {
      const { error } = backups.startBackup(id, 'schedule');
      if (error) console.warn(`Scheduled backup of server ${id}: ${error}`);
    },
  });
  const checks = timers({
    what: 'check target',
    read: (id) => db.prepare('SELECT schedule FROM scan_targets WHERE id = ?').get(id)?.schedule,
    delay: scanOptions?.jitter ?? (() => randomInt(SPREAD_MS + 1)),
    async run(id) {
      try {
        const { error } = await scans.startScheduled(id);
        if (error) console.warn(`Scheduled check of target ${id}: ${error}`);
      } catch (error) {
        console.error(`Scheduled check of target ${id} failed (${error.code ?? error.name}).`);
      }
    },
  });

  for (const { server_id: id } of db.prepare('SELECT server_id FROM backup_settings WHERE schedule IS NOT NULL').all()) {
    servers.apply(id);
  }
  for (const { id } of db.prepare('SELECT id FROM scan_targets WHERE schedule IS NOT NULL').all()) checks.apply(id);

  return {
    ...servers,
    stop() {
      servers.stop();
      checks.stop();
    },
    checks: {
      ...checks,
      /** Before a server is deleted: its targets go with it. */
      removeServer(serverId) {
        for (const { id } of db.prepare('SELECT id FROM scan_targets WHERE server_id = ?').all(serverId)) {
          checks.remove(id);
        }
      },
    },
  };
}
