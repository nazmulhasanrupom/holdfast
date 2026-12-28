// The backup passwords: the current one, and the older ones that older backups still need.
// Stored encrypted. They are never shown, logged or sent anywhere.
import { transaction } from './db.js';

export const MIN_BACKUP_PASSWORD = 12;
export const MAX_BACKUP_PASSWORD = 200;

export function createPasswords({ db, crypto }) {
  const rows = () =>
    db
      .prepare('SELECT * FROM backup_passwords ORDER BY current DESC, id DESC')
      .all()
      .map((row) => ({ id: row.id, current: row.current === 1, password: crypto.decrypt(row.secret) }));

  /** The row of this password, added when it is new. */
  function idOf(password) {
    const known = rows().find((row) => row.password === password);
    if (known) return known.id;
    const { lastInsertRowid } = db
      .prepare('INSERT INTO backup_passwords (secret, current, created_at) VALUES (?, 0, ?)')
      .run(crypto.encrypt(password), Date.now());
    return Number(lastInsertRowid);
  }

  const off = () => void db.prepare('UPDATE backup_passwords SET current = 0').run();

  return {
    /** The one new backups are locked with, or null. */
    current() {
      const row = db.prepare('SELECT secret FROM backup_passwords WHERE current = 1').get();
      return row ? crypto.decrypt(row.secret) : null;
    },
    /** Every known password, the current one first. */
    all: () => rows().map((row) => row.password),
    set: (password) =>
      transaction(db, () => {
        const id = idOf(password);
        off();
        db.prepare('UPDATE backup_passwords SET current = 1 WHERE id = ?').run(id);
      }),
    remember: (password) => void idOf(password),
    off,
  };
}
