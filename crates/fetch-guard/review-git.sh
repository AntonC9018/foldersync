# Read-only git for the fetch guard's LLM reviewer (docs/fetch-guard.md). Provider allow rules
# pre-approve this one command, so it runs only while fetch-guard holds a review grant for the
# current repository, and it refuses flags that write files or run configured commands.
#
# Usage: fetch-guard-review-git <subcommand> [args...]

read_only=(status log diff show rev-parse rev-list merge-base ls-tree ls-files cat-file blame
  shortlog describe name-rev show-ref)
# Long options (and every unambiguous abbreviation git accepts) that write, execute, or (with
# --no-index) read files outside the repository.
refused=(--output --ext-diff --textconv --filters --exec --exec-path --upload-pack
  --show-signature --no-index)
# Signature verification runs the configured gpg.program; it is also disabled below.
no_verify=(-c log.showSignature=false -c gpg.program=false -c gpg.openpgp.program=false
  -c gpg.ssh.program=false -c gpg.x509.program=false)

die() {
  printf 'fetch-guard-review-git: %s\n' "$1" >&2
  exit 2
}

sub="${1:-}"
[[ " ${read_only[*]} " == *" $sub "* ]] || die "allowed subcommands: ${read_only[*]}"
shift

for arg in "$@"; do
  [[ "$arg" == -- ]] && break
  # Format placeholders %G? %GS %GK ... request signature verification.
  [[ "$arg" == *%G* ]] && die "signature placeholders are not allowed"
  [[ "$arg" == --?* ]] || continue
  name="${arg%%=*}"
  for bad in "${refused[@]}"; do
    [[ "$bad" == "$name"* ]] && die "$arg is not allowed"
  done
done

export GIT_OPTIONAL_LOCKS=0
top="$(git -c core.fsmonitor=false rev-parse --show-toplevel)" || die "not inside a git repository"
top="$(realpath -- "$top")"

# The same directory as fetch-guard's review_dir().
if [[ -n "${XDG_RUNTIME_DIR:-}" ]]; then
  grants="$XDG_RUNTIME_DIR/fetch-guard/review-grants"
else
  grants="${TMPDIR:-/tmp}/fetch-guard-$(id -u)/review-grants"
fi
now="$(date +%s)"
granted=""
for grant in "$grants"/*; do
  [[ -f "$grant" ]] || continue
  path="" expiry=""
  { IFS= read -r path && IFS= read -r expiry; } < "$grant" || true
  if [[ "$path" == "$top" && "$expiry" =~ ^[0-9]+$ ]] && (( expiry > now )); then
    granted=1
  fi
done
[[ -n "$granted" ]] || die "no fetch-guard review is running for $top"

git=(git --no-pager -c core.fsmonitor=false "${no_verify[@]}")
case "$sub" in
  log | diff | show) exec "${git[@]}" "$sub" --no-ext-diff --no-textconv "$@" ;;
  blame) exec "${git[@]}" "$sub" --no-textconv "$@" ;;
  *) exec "${git[@]}" "$sub" "$@" ;;
esac
