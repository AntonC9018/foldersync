# Keeps an app away from its folder while "$@" runs, and brings its SQLite databases to rest first.
# foldersync runs this on both hosts: around `unison -server` on the control center, and around a
# command that waits for foldersync itself on the laptop. Whatever ends that command, a crash or a
# lost connection included, the lock is released and the app is started again.
#
# foldersync puts the assignments of $action, $folder, $kind, $first and $second in front, and
# `each_database`, which calls "$1" with each database.
unset CDPATH

report() {
  printf 'foldersync-guard: %s: %s\n' "$1" "$2"
}
stop_with() {
  report "$1" "$2" >&2 || :
  exit 75
}
# Hooks must not touch stdin and stdout, which carry Unison's protocol. Their text stays out of
# every command line, where a hook such as `pgrep -f app` would find itself.
run_hook() (
  cd -- "$folder" || exit 126
  export FOLDERSYNC_HOOK="$1"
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
start_app() {
  code=$?
  # The connection may be gone, so the app must not inherit its pipes.
  if ! run_hook "$second" >/dev/null 2>&1; then
    report failed "the start command failed" >&2
    logger -t foldersync "the start command of $folder failed" 2>/dev/null
    [ "$code" -ne 0 ] || code=75
  fi
  exit "$code"
}
# Leaves the whole database in one file. Fails with 5 (SQLITE_BUSY) while anything has it open.
settle_database() (
  cd -- "$folder" || exit
  if [ ! -e "./$1" ]; then
    # A log without its database must never be applied to the copy that is about to arrive.
    rm -f -- "./$1-wal" "./$1-shm" "./$1-journal"
    exit
  fi
  # Reading first rolls back a transaction that a crash left in the rollback journal.
  result=$(sqlite3 -batch -init /dev/null "./$1" "PRAGMA trusted_schema = OFF;
    SELECT 'objects', count(*) FROM sqlite_master; PRAGMA wal_checkpoint(TRUNCATE);" </dev/null) || exit
  case ${result##*
} in 1\|*) exit 5 ;; esac
  [ ! -e "./$1-wal" ] || exit 5
)
bring_to_rest() {
  settle_database "$1"
  case $? in
    0) ;;
    5) stop_with busy "database $1 is in use" ;;
    *) stop_with failed "cannot checkpoint database $1" ;;
  esac
}

if [ "$action" = check-after ]; then
  case $(app_running) in
    no) ;;
    yes) report running "the app started" ;;
    *) report failed "the check-running command failed after the sync" ;;
  esac
  exit
fi

# Caught rather than ignored, so that commands started here still react to them.
trap : HUP INT TERM PIPE

case $kind in
  lock)
    # `true`, because a failed redirection of the special built-in `:` ends the shell.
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
    # Set first, as a `stop` that fails or is interrupted may already have stopped the app.
    trap start_app EXIT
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

each_database bring_to_rest

"$@"
