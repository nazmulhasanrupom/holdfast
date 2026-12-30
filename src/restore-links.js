// Hard links that point outside of what is unpacked.
// tar stores a file with several names once, under the first name. The other names only say where
// that content is. When the first name is not unpacked, a plain unpack would fail, or would link
// to the live file. So the content is unpacked into a helper folder and linked from there.
// The shell needs COMMON of restore-script.js.

const S = '$';

// In $T/links, $T/order and $T/outside a newline in a name is written as the byte 1, and the
// byte 2 stands between a link and the name that holds its content.

// One verbose listing of GNU tar. C quoting tells names apart for sure.
const GNU_NAMES = String.raw`
function unquoted(  out, c, i) {
  out = ""
  while (match(s, /[\\"]/)) {
    out = out substr(s, 1, RSTART - 1)
    c = substr(s, RSTART, 1)
    s = substr(s, RSTART + 1)
    if (c == "\"") return out
    c = substr(s, 1, 1)
    if (c ~ /[0-7]/) {
      out = out sprintf("%c", 64 * substr(s, 1, 1) + 8 * substr(s, 2, 1) + substr(s, 3, 1))
      s = substr(s, 4)
      continue
    }
    s = substr(s, 2)
    i = index("abfnrtv", c)
    out = out (i ? substr("\a\b\f\n\r\t\v", i, 1) : c)
  }
  return out
}
{
  i = index($0, "\"")
  if (!i) next
  s = substr($0, i + 1)
  name = unquoted()
  print name > list
  gsub(/\n/, "\001", name)
  print name > order
  if (substr($0, 1, 1) != "h") next
  s = substr(s, index(s, "\"") + 1)
  target = unquoted()
  gsub(/\n/, "\001", target)
  print name "\002" target > links
}`;

// BusyBox has no quoting. Its plain listing has one line for each member, with control characters
// shown as ?. Its verbose one has the name as it is, and a hard link's target with ? in it: the
// target is then looked for among the names. So the two are read side by side.
const BUSYBOX_NAMES = String.raw`
function encoded(n) { gsub(/\n/, "\001", n); return n }
function done_with(  n, name) {
  if (said == "") return
  n = length(plain)
  name = said
  if (type == "-" && substr(said, n + 1, 4) == " -> " && fits(substr(said, 1, n), plain)) {
    from[++count] = encoded(substr(said, 1, n))
    to[count] = substr(said, n + 5)
  } else if (type == "-") file[name] = 1
}
function fits(n, mask,  i, c) {
  if (length(n) != length(mask)) return 0
  for (i = 1; i <= length(mask); i++) {
    c = substr(mask, i, 1)
    if (c != "?" && c != substr(n, i, 1)) return 0
  }
  return 1
}
function real(mask,  n, found, many) {
  if (mask in file) return mask
  if (!index(mask, "?")) return ""
  for (n in file) if (fits(n, mask)) { found = n; many++ }
  return many == 1 ? found : ""
}
BEGIN {
  head = "^[-a-zA-Z?][-rwxsStT]+ +[^ ]+ +[0-9]+ +[0-9]+-[0-9]+-[0-9]+ [0-9:]+ "
  while ((getline v < verbose) > 0) {
    if (!match(v, head)) { said = said "\n" v; continue }
    at = RLENGTH
    done_with()
    if ((getline plain < list) <= 0) exit 1
    type = substr(v, 1, 1)
    said = substr(v, at + 1)
  }
  done_with()
  for (i = 1; i <= count; i++) print from[i] "\002" encoded(real(to[i])) > links
}`;

/** For verifyScript: lists the archive into $T/list and notes its hard links. */
export const LIST = String.raw`
list_archive() {
  : >"$T/list" && : >"$T/order" && : >"$T/links" || return 1
  if [ -n "$gnu" ]; then
    rm -f "$T/unread"
    { LC_ALL=C tar -tvzf "$A" --numeric-owner --quoting-style=c 2>/dev/null || : >"$T/unread"; } |
      LC_ALL=C awk -v list="$T/list" -v order="$T/order" -v links="$T/links" '${GNU_NAMES}' || return 1
    [ ! -e "$T/unread" ] || return 1
  else
    LC_ALL=C.UTF-8 tar -tzf "$A" >"$T/list" 2>/dev/null &&
      LC_ALL=C.UTF-8 tar -tvzf "$A" --numeric-owner >"$T/verbose" 2>/dev/null &&
      LC_ALL=C awk -v list="$T/list" -v verbose="$T/verbose" -v links="$T/links" \
        '${BUSYBOX_NAMES}' </dev/null || return 1
    rm -f "$T/verbose"
  fi
  [ -s "$T/links" ] || rm -f "$T/order"
}
`;

// The members of one call of tar come as the first arguments of awk.
const MEMBERS = String.raw`
function inside(p,  i) {
  for (i = 1; i <= items; i++) if (p == item[i] || index(p, item[i] "/") == 1) return i
  return 0
}
BEGIN {
  FS = "\002"
  items = ARGC - files - 1
  for (i = 1; i <= items; i++) { item[i] = ARGV[i]; gsub(/\n/, "\001", item[i]); ARGV[i] = "" }
}`;

/** For the apply script, before unpack(). */
export const LINKS = String.raw`
linkdir=''
drop_links() { [ -z "$linkdir" ] || rm -rf -- "$linkdir"; linkdir=''; }
SEP=$(printf '\002')

# links_outside <member>...: the hard links among them whose content is not among them.
# Writes them to $T/outside, and to $T/first the number of the member that holds the first one.
links_outside() {
  [ -s "$T/links" ] || return 1
  LC_ALL=C awk -v files=1 -v first="$T/first" '${MEMBERS}
    { k = inside($1) }
    k && ($2 == "" || !inside($2)) { print; if (!found++) print k > first }
    END { exit !found }' "$@" "$T/links" >"$T/outside"
}

# A name without its first $strip parts: where it goes below the destination.
below() {
  printf '%s' "$1" | LC_ALL=C awk -v strip="$strip" -F/ '{ out = ""
    for (i = strip + 1; i <= NF; i++) out = out (i > strip + 1 ? "/" : "") $i
    sub(/^\.\//, "", out); printf "%s", out }'
}

# A new folder for the content, on the file system of the item if it can be. Mode 700.
link_folder() {
  dest=$base
  d=$base
  if [ -n "$1" ]; then dest=$base/$1; d=${S}{dest%/*}; fi
  while [ "$d" != "$base" ] && [ ! -d "$d" ]; do d=${S}{d%/*}; done
  if [ -d "$dest" ] && [ "$(stat -c %d "$dest")" != "$(stat -c %d "$d/.")" ]; then d=$dest; fi
  linkdir=$(mktemp -d "$d/.server-manager-links.XXXXXXXX" 2>/dev/null) ||
    linkdir=$(mktemp -d "$base/.server-manager-links.XXXXXXXX" 2>"$T/tarerr") || { linkdir=''; return 1; }
}

as_regex() { printf '%s' "$1" | LC_ALL=C sed 's/[[\\.*^$]/\\&/g'; }
as_replacement() { printf '%s' "$1" | LC_ALL=C sed 's/[\\&]/\\&/g'; }
as_pattern() { LC_ALL=C sed 's/[][\\*?]/\\&/g'; }

# GNU tar, one read of the archive. Every name and every hard link target gets the helper folder
# put in front; the members take it off again. So only what is outside of them goes into the helper.
unpack_far() {
  D=$(printf '\001')
  pad=''
  i=0
  while [ "$i" -lt "$strip" ]; do pad="p/$pad"; i=$((i + 1)); done
  H=${S}{linkdir#"$base"/}
  count=$#
  # The names to take, in the order of the archive: with --same-order tar stays fast with very many.
  LC_ALL=C awk -v files=2 '${MEMBERS}
    FILENAME == ARGV[ARGC - 2] { want[$2] = 1; next }
    { k = inside($0) }
    k { if (k != last) print item[k]; last = k; next }
    { last = 0 }
    $0 in want { print; delete want[$0] }' "$@" "$T/outside" "$T/order" | tr '\n\001' '\000\n' >"$T/pick"
  hre=$pad$(as_regex "$H")
  set -- "$@" "--transform=s$D^$D$pad$(as_replacement "$H")/${S}{D}S"
  i=0
  for name in "$@"; do
    [ "$i" -lt "$count" ] || break
    set -- "$@" "--transform=s$D^$hre/\\($(as_regex "$name")\\)\\(/\\|\$\\)$D\\1\\2${S}{D}S"
    i=$((i + 1))
  done
  shift "$count"
  tar -xzf "$A" --no-unquote -C "$into" -p --numeric-owner $keep --same-order \
    --strip-components="$strip" "$@" --null -T "$T/pick" >/dev/null 2>"$T/tarerr"
}

# BusyBox cannot rename while it unpacks: first the content goes into the helper folder, then
# the members are unpacked without these links, which are made afterwards.
unpack_far_busybox() {
  LC_ALL=C awk -F"$SEP" '$2 != "" && !seen[$2]++ { print $2 }' "$T/outside" >"$T/targets"
  if [ -s "$T/targets" ]; then
    (
      set --
      grep "$(printf '\001')" "$T/targets" >"$T/odd"
      while IFS= read -r line; do set -- "$@" "$(printf '%s' "$line" | tr '\001' '\n' | as_pattern)"; done <"$T/odd"
      grep -v "$(printf '\001')" "$T/targets" | as_pattern >"$T/plain"
      tar -xzf "$A" -C "$linkdir" --numeric-owner -T "$T/plain" -- "$@" >/dev/null 2>&1
    )
  fi
  cut -d "$SEP" -f 1 "$T/outside" >"$T/skipped"
  as_pattern <"$T/skipped" | tr '\001' '?' >"$T/exclude-links"
  count=$#
  for name in "$@"; do
    # A member that is such a link itself is not asked for.
    printf '%s\n' "$name" | tr '\n' '\001' | sed "s/$(printf '\001')$//" >"$T/one"
    grep -qxF -f "$T/one" "$T/skipped" || set -- "$@" "$(printf '%s' "$name" | as_pattern)"
  done
  shift "$count"
  : >"$T/tarerr"
  [ $# = 0 ] || tar -xzf "$A" -C "$into" --numeric-owner --strip-components "$strip" \
    -X "$T/exclude-links" -- "$@" >/dev/null 2>"$T/tarerr"
}

# Links what is not linked yet from the helper folder. Across file systems it is copied.
# Names that could not be made go to $T/unlinked.
link_outside() {
  B=$base K=$linkdir LC_ALL=C awk -F"$SEP" -v strip="$strip" '$2 != "" {
    n = split($1, part, "/"); out = ""
    for (i = strip + 1; i <= n; i++) out = out (i > strip + 1 ? "/" : "") part[i]
    sub(/^\.\//, "", out); out = ENVIRON["B"] "/" out
    print out
    print ENVIRON["K"] "/" $2
    if ($2 in first) print first[$2]; else { print "-"; first[$2] = out } }' "$T/outside" |
    tr '\n\001' '\000\n' | xargs -0 -n 30 sh -c '
    say() { { printf "%s" "$1" | tr "\n" "?"; echo; } >>"$0"; }
    while [ $# -ge 3 ]; do
      to=$1; from=$2; same=$3; shift 3
      [ ! "$from" -ef "$to" ] || continue
      if { [ ! -e "$from" ] && [ ! -h "$from" ]; } || { [ -d "$to" ] && [ ! -h "$to" ]; }; then
        say "$to"; continue
      fi
      [ -d "${S}{to%/*}" ] || mkdir -p "${S}{to%/*}"
      rm -f -- "$to"
      if [ "$same" != - ] && ln -- "$same" "$to" 2>/dev/null; then continue; fi
      ln -- "$from" "$to" 2>/dev/null || cp -a -- "$from" "$to" 2>/dev/null || say "$to"
    done' "$T/unlinked"
}
`;
