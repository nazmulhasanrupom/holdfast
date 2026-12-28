// PHP files in the uploads folder of WordPress. Uploads hold pictures and documents, so a PHP file
// there was most likely put there by an intruder. The server side is shell and awk: files are found
// by their name, and only path, size, date and SHA-256 come back, never what is in them.
import path from 'node:path';

const MAX_FILES = 20;
// Files after this many are counted, not hashed.
const MAX_HASHED = 2000;

// PHP runs a file with one of these endings.
const RUNNABLE = /\.(php[3-8]?|phtml|phar|pht)$/i;

export const FILE_NAMES = ['*.php', '*.php[3-8]', '*.phtml', '*.phar', '*.pht']
  .flatMap((name) => [name, `${name}.*`])
  .concat('.htaccess', '.user.ini')
  .map((name) => `-iname '${name}'`)
  .join(' -o ');

// An index.php that does nothing: only the open tag, comments and white space. Status 0 when it is
// one. Run with each CR turned into a new line, as PHP ends a line comment at either.
const HARMLESS_AWK = String.raw`{ s = s $0 "\n" }
END {
  sub(/^\357\273\277/, "", s); sub(/^[ \t\n]+/, "", s)
  if (s == "") exit 0
  if (tolower(substr(s, 1, 5)) != "<?php") exit 1
  s = substr(s, 6)
  if (s != "" && s !~ /^[ \t\n]/) exit 1
  while (s != "") {
    if (match(s, /^[ \t\n]+/)) { s = substr(s, RLENGTH + 1); continue }
    two = substr(s, 1, 2)
    if (two == "/*") { j = index(substr(s, 3), "*/"); if (!j) exit 1; s = substr(s, j + 4); continue }
    if (two == "//" || (substr(s, 1, 1) == "#" && two != "#[")) {
      l = index(s, "\n"); e = index(s, "?>")
      if (e && (!l || e < l)) { s = substr(s, e); continue }
      if (!l) break
      s = substr(s, l + 1); continue
    }
    if (two == "?>") { if (substr(s, 3) !~ /^[ \t\n]*$/) exit 1; break }
    exit 1
  }
  exit 0
}`;

// The settings of a .htaccess or .user.ini that make PHP run. Only their names are printed.
const ON_AWK = String.raw`BEGIN {
  N["sethandler"] = "SetHandler"; N["forcetype"] = "ForceType"; N["addhandler"] = "AddHandler"; N["addtype"] = "AddType"
}
{
  line = tolower($0); sub(/^[ \t]+/, "", line)
  if (line ~ /^[#;]/) next
  n = split(line, w, /[ \t=]+/)
  if (w[1] in N && w[2] ~ /php|cgi|x-httpd/) found[N[w[1]]] = 1
  i = (w[1] == "php_value" || w[1] == "php_admin_value") ? 2 : 1
  if ((w[i] == "auto_prepend_file" || w[i] == "auto_append_file") && w[i + 1] != "" && w[i + 1] !~ /^(none|""|'')$/) found[w[i]] = 1
}
END { for (d in found) print d }`;

// Does a .htaccess clearly stop PHP in its folder? Prints "off" when it does.
export const OFF_AWK = String.raw`{
  line = tolower($0); sub(/^[ \t]+/, "", line)
  if (line ~ /^#/) next
  if (line ~ /^<files/) { files++; php = line ~ /php|\.ph/; next }
  if (line ~ /^<\/files/) { files--; php = 0; next }
  if (line ~ /^<ifmodule/) { module++; next }
  if (line ~ /^<\/ifmodule/) { module--; next }
  if (!module && line ~ /^php(_admin)?_flag[ \t]+engine[ \t]+(off|0)/) off = 1
  if ((!files || php) && line ~ /^(require[ \t]+all[ \t]+denied|deny[ \t]+from[ \t]+all)/) off = 1
}
END { if (off) print "off" }`;

// Runs for the files that find gives it. Every record ends with a NUL, so no file name can fake one.
const ONE_SH = String.raw`rec() { printf '%s %s' "$M" "$1"; shift; for a do printf '\t%s' "$a"; done; printf '\0'; }
i=$1; shift
k=0
for f do
  s=$(stat -c '%s %Y' "$f" 2>/dev/null) || continue
  size=$(($(printf '%s' "$s" | cut -d ' ' -f 1) + 0))
  when=$(printf '%s' "$s" | cut -d ' ' -f 2)
  if [ -L "$f" ]; then rec link "$i" "$size" "$when" "$f"; continue; fi
  case $(printf '%s' "$f" | sed 's|.*/||' | tr 'A-Z' 'a-z') in
    .htaccess|.user.ini)
      if [ "$size" -gt 65536 ] || [ ! -r "$f" ]; then rec note unread "$i"; continue; fi
      for d in $(tr -d '\000' <"$f" | tr '\r' '\n' | awk "$HF_ON"); do rec conf "$i" "$d" "$f"; done
      continue ;;
    index.php)
      # A zero byte could hide code from awk, so such a file is never taken as harmless.
      if [ "$size" -le 200 ] && [ -r "$f" ] && [ "$(($(tr -d '\000' <"$f" | wc -c) + 0))" -eq "$size" ] &&
        tr '\r' '\n' <"$f" | awk "$HF_HARMLESS"; then rec harmless "$i" "$f"; continue; fi ;;
  esac
  k=$((k + 1))
  h=-
  if [ "$k" -le ${MAX_HASHED} ]; then h=$(sha256sum <"$f" 2>/dev/null | cut -c 1-64); fi
  rec php "$i" "$size" "$when" "$h" "$f"
done
exit 0`;

/** The variables the script of a look needs. quote is shellQuote. */
export const filesSetup = (quote) =>
  `HF_HARMLESS=${quote(HARMLESS_AWK)}\nHF_ON=${quote(ON_AWK)}\nHF_OFF=${quote(OFF_AWK)}\nHF_ONE=${quote(ONE_SH)}\nexport M HF_HARMLESS HF_ON\n`;

export const clean = (text) => String(text).replace(/[\p{Cc}\u2028\u2029\u202a-\u202e\u2066-\u2069]/gu, '?');

const date = (seconds) => {
  const at = new Date(Number(seconds) * 1000);
  return Number.isNaN(at.getTime()) ? 'not known' : `${at.toISOString().slice(0, 19).replace('T', ' ')} UTC`;
};

const FILE_FIX = [
  'Do not delete the file at once: it shows when and how the intruder came in.',
  '1. Copy it to a safe folder outside the website and keep its date (cp -p).',
  '2. Look in the web logs for who called it.',
  '3. Update WordPress, all plugins and all themes.',
  '4. Change all passwords (WordPress users, database, SSH, FTP) and the keys in wp-config.php.',
  '5. Then remove the file. If in doubt, restore a backup from before the date of the file.',
].join('\n');

const WHY = 'Uploads hold pictures and documents. PHP there is most likely a back door that lets a stranger run commands on the server.';

const ON_FIX = 'Copy the file aside with its date, then remove the line or the file. WordPress needs no such setting in uploads. Look for PHP files that were run through it.';

const finding = (severity, category, title, where, evidence, why, fix, key) => ({
  category,
  severity,
  title,
  where_at: where,
  evidence,
  why,
  fix,
  dedupe_key: key,
});

/**
 * The findings of one site. files are {type: 'php' | 'link', path, size, when, sha}, confs are
 * {path, directive}.
 */
export function fileFindings({ folder, files = [], confs = [] }) {
  const out = [];
  const rel = (file) => clean(path.posix.relative(folder, file));
  const keyOf = (kind, file) => `wp:${kind}:${folder}:${rel(file)}`;
  const run = files.filter((f) => RUNNABLE.test(f.path)).sort((a, b) => b.when - a.when || a.path.localeCompare(b.path));
  for (const file of run.slice(0, MAX_FILES)) {
    const link = file.type === 'link';
    const evidence = [
      `Path: ${clean(file.path)}`,
      link ? 'This is a link to another file. It was not followed.' : `Size: ${file.size} bytes`,
      `Changed: ${date(file.when)}`,
      ...(file.sha && file.sha !== '-' ? [`SHA-256: ${file.sha}`] : []),
    ].join('\n');
    const title = link ? 'Link with a PHP name in uploads' : 'PHP file in uploads';
    out.push(finding('critical', 'compromise', title, clean(file.path), evidence, WHY, FILE_FIX, keyOf('php', file.path)));
  }
  const more = run.length - MAX_FILES;
  if (more > 0) {
    out.push(
      finding(
        'critical',
        'compromise',
        'More PHP files in uploads',
        folder,
        `${more} more PHP files besides the ${MAX_FILES} newest, which are listed one by one.`,
        WHY,
        FILE_FIX,
        `wp:php-more:${folder}`,
      ),
    );
  }
  const other = files.filter((f) => !RUNNABLE.test(f.path));
  for (const file of other.slice(0, MAX_FILES)) {
    out.push(
      finding(
        'info',
        'wordpress',
        'File with a PHP name inside its name in uploads',
        clean(file.path),
        `Path: ${clean(file.path)}\nChanged: ${date(file.when)}`,
        'Most servers do not run such a file. A wrong server setting can.',
        'Look whether you know this file. If not, copy it aside and remove it.',
        keyOf('name', file.path),
      ),
    );
  }
  for (const { path: file, directive } of confs.slice(0, MAX_FILES)) {
    out.push(
      finding(
        'high',
        'compromise',
        'A settings file in uploads switches PHP on',
        clean(file),
        `Path: ${clean(file)}\nSetting: ${clean(directive)}`,
        'It can make the server run files in uploads as PHP, also files that look like pictures.',
        ON_FIX,
        `${keyOf('conf', file)}:${directive}`,
      ),
    );
  }
  return out;
}
