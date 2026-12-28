// One schedule per server, run by croner.
import { Cron } from 'croner';

export const FREQUENCIES = ['daily', 'weekly', 'monthly'];
export const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

const TIME = /^([01]\d|2[0-3]):([0-5]\d)$/;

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

export function createScheduler({ db, backups }) {
  const jobs = new Map();

  function remove(serverId) {
    jobs.get(serverId)?.stop();
    jobs.delete(serverId);
  }

  /** Reads the saved schedule of a server and replaces its timer. */
  function apply(serverId) {
    remove(serverId);
    try {
      const row = db.prepare('SELECT schedule FROM backup_settings WHERE server_id = ?').get(serverId);
      const schedule = row?.schedule ? JSON.parse(row.schedule) : null;
      if (!schedule?.enabled) return;
      const job = new Cron(toCron(schedule), { timezone: schedule.timezone, catch: true, unref: true }, () => {
        const { error } = backups.startBackup(serverId, 'schedule');
        if (error) console.warn(`Scheduled backup of server ${serverId}: ${error}`);
      });
      jobs.set(serverId, job);
    } catch (error) {
      console.error(`Could not schedule server ${serverId}: ${error.message}`);
    }
  }

  for (const { server_id: id } of db.prepare('SELECT server_id FROM backup_settings WHERE schedule IS NOT NULL').all()) {
    apply(id);
  }

  return {
    apply,
    remove,
    next: (serverId) => jobs.get(serverId)?.nextRun() ?? null,
    job: (serverId) => jobs.get(serverId) ?? null,
    stop: () => [...jobs.keys()].forEach(remove),
  };
}
