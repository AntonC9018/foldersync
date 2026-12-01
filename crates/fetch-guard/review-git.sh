# Read-only git for the fetch guard's LLM reviewer (`reviewer.gitWrapper`). Provider allow rules
# pre-approve this one command, so it runs only while fetch-guard holds a review grant for the
# current repository, and it refuses flags that write files, run configured commands, or read
# files outside the repository.
#
# Usage: fetch-guard-review-git <subcommand> [args...]

read_only=(status log diff show rev-parse rev-list merge-base ls-tree ls-files cat-file blame
  shortlog describe name-rev show-ref)
# Long options (and every unambiguous abbreviation git accepts) that write, execute, or read
# files outside the repository. `--verbose` is for `status`, whose verbose diff runs textconv.
# `--remerge-diff` re-merges untrusted merges, which runs configured merge drivers and filters.
refused=(--output --ext-diff --textconv --filters --exec --exec-path --upload-pack
  --show-signature --no-index --submodule --contents --ignore-revs-file --verbose
  --exclude-from --exclude-per-directory --resolve-git-dir --remerge-diff)
# Exact options that merely share a prefix with a refused one.
harmless=(--exclude)
# Short options, alone or bundled, refused per subcommand: blame -S, ls-files -X and the -O
# order file read files; status -v runs textconv.
declare -A refused_short=([blame]=S [status]=v [ls-files]=X [diff]=O [log]=O [show]=O)
# Signature checks run gpg.program, submodule diffs ignore --no-ext-diff, re-merge diffs run
# merge drivers, and log.showRoot=false would hide root commits' patches.
safe_config=(-c core.fsmonitor=false -c log.showSignature=false -c gpg.program=false
  -c gpg.openpgp.program=false -c gpg.ssh.program=false -c gpg.x509.program=false
  -c diff.submodule=short -c log.diffMerges=first-parent -c log.showRoot=true)

die() {
  printf 'fetch-guard-review-git: %s\n' "$1" >&2
  exit 2
}

# Environment variables can point git at another repository or extra configuration.
for var in "${!GIT_@}"; do
  unset "$var"
done

sub="${1:-}"
allowed=""
for name in "${read_only[@]}"; do
  [[ "$sub" == "$name" ]] && allowed=1
done
[[ -n "$allowed" ]] || die "allowed subcommands: ${read_only[*]}"
shift

short="${refused_short[$sub]:-}"
signature_placeholder='%[-+ ]?G'
previous=""
for arg in "$@"; do
  [[ "$arg" == -- || "$arg" == --end-of-options ]] && break
  # --diff-merges=r and =remerge (also as a separate argument) re-merge like --remerge-diff.
  merges=""
  [[ "$previous" == --diff-merges ]] && merges="$arg"
  [[ "$arg" == --diff-merges=* ]] && merges="${arg#*=}"
  [[ "$merges" == r* ]] && die "re-merge diffs are not allowed"
  previous="$arg"
  # Format placeholders %G? %GS %GK ..., also with a +, - or space modifier, request signature
  # verification.
  [[ "$arg" =~ $signature_placeholder ]] && die "signature placeholders are not allowed"
  if [[ -n "$short" && "$arg" == -[!-]* && "$arg" == *["$short"]* ]]; then
    die "$arg is not allowed for $sub"
  fi
  [[ "$arg" == --?* ]] || continue
  name="${arg%%=*}"
  [[ " ${harmless[*]} " == *" $name "* ]] && continue
  for bad in "${refused[@]}"; do
    [[ "$bad" == "$name"* ]] && die "$arg is not allowed"
  done
done

export GIT_OPTIONAL_LOCKS=0
top="$(git -c core.fsmonitor=false rev-parse --show-toplevel)" || die "not inside a git repository"
top="$(realpath -- "$top")"

# `git diff` compares two files outside the repository (--no-index) whenever a path argument
# leaves the working tree, so every non-option argument, and everything after `--` or
# `--end-of-options`, must resolve inside it.
if [[ "$sub" == diff ]]; then
  paths_only=""
  for arg in "$@"; do
    if [[ -z "$paths_only" ]]; then
      [[ "$arg" == -- || "$arg" == --end-of-options ]] && paths_only=1 && continue
      [[ "$arg" == -* ]] && continue
    fi
    resolved="$(realpath -m -- "$arg")"
    [[ "$resolved" == "$top" || "$resolved" == "$top"/* ]] || die "$arg is outside the repository"
  done
fi

# The same directory as fetch-guard's review_dir(). Another user can create the shared /tmp
# fallback first, so only directories and grants that are ours, and not symlinks, count.
if [[ -n "${XDG_RUNTIME_DIR:-}" ]]; then
  state="$XDG_RUNTIME_DIR/fetch-guard"
else
  state="${TMPDIR:-/tmp}/fetch-guard-$(id -u)"
fi
grants="$state/review-grants"
ours() { [[ -O "$1" && ! -L "$1" ]]; }
now="$(date +%s)"
granted=""
if ours "$state" && ours "$grants"; then
  for grant in "$grants"/*; do
    if [[ ! -f "$grant" ]] || ! ours "$grant"; then
      continue
    fi
    path="" expiry=""
    { IFS= read -r path && IFS= read -r expiry; } < "$grant" || true
    if [[ "$path" == "$top" && "$expiry" =~ ^[0-9]+$ ]] && (( expiry > now )); then
      granted=1
    fi
  done
fi
[[ -n "$granted" ]] || die "no fetch-guard review is running for $top"

git=(git --no-pager "${safe_config[@]}")
case "$sub" in
  log | diff | show) exec "${git[@]}" "$sub" --no-ext-diff --no-textconv "$@" ;;
  blame) exec "${git[@]}" "$sub" --no-textconv "$@" ;;
  *) exec "${git[@]}" "$sub" "$@" ;;
esac
