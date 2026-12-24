# Keeps an app away from its folder while "$@" runs, and brings its SQLite databases to rest first.
# foldersync runs this on both hosts: around `unison -server` on the control center, and around a
# command that waits for foldersync itself on the laptop. Whatever ends that command, a crash or a
# lost connection included, logs that no longer fit their database are moved away, the lock is
# released and the app is started again.
#
# foldersync puts these in front: $action; $folder; $state, its state directory; $key, which names
# the folder there; $run, which names this sync; $discarded, where it puts what it discards, relative
# to $state; $retention_days for that, unless foldersync itself prunes it; $patience in seconds;
# $kind, $first and $second of the hooks; and `each_database`, which calls "$1" with each database.
unset CDPATH

report() {
  printf 'foldersync-guard: %s: %s\n' "$1" "$2"
}
stop_with() {
  report "$1" "$2" >&2 || :
  exit 75
}
# For what goes wrong after the command, when nobody may be listening any more: `finish` prints it.
report_later() {
  report "$1" "$2" >>"$results"
  logger -t foldersync "$folder: $2" 2>/dev/null || :
}
# Hooks must not touch stdin and stdout, which carry Unison's protocol. Their text stays out of
# every command line, where a hook such as `pgrep -f app` would find itself. They run in the home
# directory, as the other host can put files into the folder that a command picks up from where it
# runs, such as a compose file.
run_hook() (
  # An empty path would leave them where they are.
  [ -n "$HOME" ] && cd -- "$HOME" || exit 126
  export FOLDERSYNC_HOOK="$1"
  # An app that `start` leaves running must not keep the lock.
  exec 8>&-
  exec sh -c 'hook=$FOLDERSYNC_HOOK; unset FOLDERSYNC_HOOK; eval "$hook"' </dev/null >&2
)
# Prints whether the app runs, or `unknown` if the check itself could not run or was killed.
app_running() {
  run_hook "$first"
  code=$?
  if [ "$code" -eq 0 ]; then
    echo yes
  elif [ "$code" -lt 126 ]; then
    echo no
  else
    echo unknown
  fi
}
# True if SQLite would apply a log beside database $1 to it. A journal that starts with a zero byte
# is spent, as `journal_mode = PERSIST` leaves it.
has_log() {
  [ -e "./$1-wal" ] \
    || { [ -s "./$1-journal" ] && ! [ "$(od -An -tu1 -N1 -- "./$1-journal")" -eq 0 ]; }
}
# Unison replaces a file by renaming another over it, which changes this.
identity() (
  cd -- "$folder" && ls -di -- "./$1" 2>/dev/null
)
# Moves the log away that lies beside database $1, if Unison replaced the database that was $2.
# Fails with 1 if it did, and with 2 if it could not.
move_log() (
  [ "$(identity "$1")" != "$2" ] && cd -- "$folder" && [ -e "./$1" ] && has_log "$1" || exit 0
  umask 077
  mkdir -p -- "$(dirname -- "$state/$discarded/$1")" || exit 2
  for suffix in wal journal shm; do
    [ ! -e "./$1-$suffix" ] || mv -f -- "./$1-$suffix" "$state/$discarded/$1-$suffix" || exit 2
  done
  exit 1
)
discard_log() {
  count=$((count + 1))
  eval "before=\$identity_$count"
  move_log "$1" "$before"
  case $? in
    0) ;;
    1) report_later logs "$1 (its old log is now in $state/$discarded)" ;;
    *)
      report_later logs "$1 (its old log could not be moved away, so delete it before the app runs)"
      log_remains=yes
      ;;
  esac
}
leave() {
  code=$?
  count=0 log_remains=
  # Before the app can open the databases again.
  [ -z "$at_rest" ] || each_database discard_log
  if [ -n "$log_remains" ] && [ "$kind" = stop-start ]; then
    report_later failed "the app was not started, as it would damage its database"
  elif [ "$kind" = stop-start ]; then
    # The connection may be gone, so the app must not inherit its pipes.
    run_hook "$second" >/dev/null 2>&1 \
      || report_later failed "the start command failed, so the app may still be stopped"
  fi
  exit "$code"
}
# Leaves the whole database in one file. Fails with 5 (SQLITE_BUSY) while anything has it open, and
# with 11 (SQLITE_CORRUPT) if it is damaged.
settle_database() (
  cd -- "$folder" || exit
  if [ ! -e "./$1" ]; then
    # A log without its database must never be applied to the copy that is about to arrive.
    rm -f -- "./$1-wal" "./$1-shm" "./$1-journal"
    exit
  fi
  # Checked without merging the write-ahead log, which may be what damages it. Status 1 means that
  # SQLite cannot check a schema that needs the app's own functions or collations.
  checked=$(sqlite3 -batch -init /dev/null "./$1" ".dbconfig no_ckpt_on_close on" \
    "PRAGMA trusted_schema = OFF; PRAGMA quick_check(1);" </dev/null)
  case $? in
    0)
      [ "${checked##*
}" = ok ] || exit 11
      ;;
    1) ;;
    *) exit ;;
  esac
  # Locking first rolls back a transaction that a crash left in the rollback journal, and fails
  # while an app is in the middle of one.
  result=$(sqlite3 -batch -init /dev/null "./$1" "PRAGMA trusted_schema = OFF;
    BEGIN EXCLUSIVE; SELECT 'objects', count(*) FROM sqlite_master; COMMIT;
    PRAGMA wal_checkpoint(TRUNCATE);" </dev/null) || exit
  case ${result##*
} in 1\|*) exit 5 ;; esac
  ! has_log "$1" || exit 5
)
bring_to_rest() {
  settle_database "$1"
  case $? in
    0) ;;
    5) stop_with busy "database $1 is in use" ;;
    11) stop_with failed "database $1 is damaged" ;;
    *) stop_with failed "cannot checkpoint database $1" ;;
  esac
  count=$((count + 1))
  eval "identity_$count=\$(identity \"\$1\")"
}
check_idle() {
  ! (cd -- "$folder" && has_log "$1") || report busy "database $1 is in use"
}

# Waits until this sync's guard has ended here, if it began, and prints what went wrong in it.
finish() {
  [ "$(cat -- "$lock_file" 2>/dev/null)" = "$run" ] || return 0
  exec 8<"$lock_file"
  if ! flock -x -w "$patience" 8; then
    report failed "the app guard is still running"
    return
  fi
  cat -- "$results"
  true >"$results"
  exec 8<&-
}
check_after() {
  [ "$kind" = check-running ] || return 0
  case $(app_running) in
    no) ;;
    yes) report running "the app started" ;;
    *) report failed "the check-running command failed after the sync" ;;
  esac
}

(umask 077 && mkdir -p -- "$state") && state=$(cd -- "$state" && pwd -P) \
  || stop_with failed "cannot create $state"
lock_file=$state/.app-$key.lock
results=$state/.app-$key.log

case $action in
  idle) each_database check_idle; exit ;;
  finish) finish; exit ;;
  finish-synced) finish; check_after; exit ;;
esac

# Caught rather than ignored, so that commands started here still react to them.
trap : HUP INT TERM PIPE

# Creating it for the lock would make every file in it look deleted.
root=$(cd -- "$folder" 2>/dev/null && pwd -P) || stop_with failed "cannot open the folder"
case $state/ in
  "$root"/*) stop_with failed "foldersync's own state directory is inside the folder" ;;
esac
# `true`, because a failed redirection of the special built-in `:` ends the shell.
true >>"$lock_file" || stop_with failed "cannot create $lock_file"
exec 8<>"$lock_file"
flock -n -x -E 5 8
case $? in
  0) ;;
  5) stop_with busy "another sync of it has not ended" ;;
  *) stop_with failed "cannot lock $lock_file" ;;
esac
printf '%s\n' "$run" >"$lock_file" || stop_with failed "cannot write to $state"
# The laptop never heard of it, and a damaged database must not sync. `finish` prints it now.
! grep -q '^foldersync-guard: logs: ' "$results" 2>/dev/null \
  || stop_with failed "the previous sync, which was interrupted, found an old database log"
true >"$results" || stop_with failed "cannot write to $state"
[ -z "$retention_days" ] || [ ! -d "$state/discarded" ] \
  || find "$state/discarded" -mindepth 2 -maxdepth 2 -type d -mtime "+$retention_days" \
    -exec rm -rf -- {} +
at_rest=
# Set before `stop` runs, as one that fails or is interrupted may already have stopped the app.
trap leave EXIT

case $kind in
  lock)
    { mkdir -p -- "$(dirname -- "$folder/$first")" && true >>"$folder/$first"; } \
      || stop_with failed "cannot create the lock file $first"
    exec 9<>"$folder/$first"
    flock -n -x -E 5 9
    case $? in
      0) ;;
      5) stop_with busy "the app holds $first" ;;
      *) stop_with failed "cannot lock $first" ;;
    esac
    ;;
  stop-start)
    run_hook "$first" || stop_with failed "the stop command failed"
    ;;
  check-running)
    case $(app_running) in
      no) ;;
      yes) stop_with busy "the app is running" ;;
      *) stop_with failed "the check-running command failed" ;;
    esac
    ;;
  *) stop_with failed "unknown guard kind $kind" ;;
esac

count=0
each_database bring_to_rest
at_rest=yes

"$@"
