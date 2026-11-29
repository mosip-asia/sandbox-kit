#!/bin/sh
# Kit-owned exact checkout and bootstrap for the two audited source consumers.
# Deployment callers must pass their group lock check before requesting execution.
set -eu
umask 077

mode=${1:?Expected postgres-init or masterdata-loader}
check_only=${2:-}
case "$mode" in postgres-init|masterdata-loader) ;; *) echo 'Unsupported source consumer' >&2; exit 1 ;; esac
case "$check_only" in ''|--checkout-only|--execute-reviewed-bootstrap) ;; *) echo 'Unsupported launcher argument' >&2; exit 1 ;; esac
test "$#" -le 2
if test -z "$check_only"; then
  echo 'Bootstrap denied: explicit checkout or reviewed execution mode is required' >&2
  exit 78
fi

: "${KIT_SOURCE_REPOSITORY:?Locked public repository is required}"
: "${KIT_SOURCE_COMMIT:?Full locked commit is required}"
printf '%s\n' "$KIT_SOURCE_REPOSITORY" | grep -Eq '^https://github\.com/mosip/[A-Za-z0-9._-]+$' || {
  echo 'Only reviewed public MOSIP repository locators are accepted' >&2; exit 1;
}
test "${#KIT_SOURCE_COMMIT}" -eq 40
case "$KIT_SOURCE_COMMIT" in *[!0-9a-f]*) echo 'Expected immutable commit' >&2; exit 1 ;; esac

# A fresh directory avoids stale data after a failed clone or checkout. No
# branch name, tag, original image clone command or source worktree is consumed.
kit_source_dir=$(mktemp -d /tmp/sandboxkit-source.XXXXXXXX)
trap 'rm -rf "$kit_source_dir"' EXIT HUP INT TERM
git -c core.hooksPath=/dev/null init -q "$kit_source_dir"
git -c core.hooksPath=/dev/null -C "$kit_source_dir" remote add origin "$KIT_SOURCE_REPOSITORY"
GIT_TERMINAL_PROMPT=0 git -c credential.helper= -c core.hooksPath=/dev/null \
  -c http.followRedirects=false -C "$kit_source_dir" fetch --quiet --no-tags --depth=1 origin "$KIT_SOURCE_COMMIT"
git -c core.hooksPath=/dev/null -C "$kit_source_dir" checkout --quiet --detach FETCH_HEAD
test "$(git -C "$kit_source_dir" rev-parse HEAD)" = "$KIT_SOURCE_COMMIT"

case "$mode" in
  postgres-init)
    : "${DB_SCRIPTS_DIR:?Locked schema scripts directory is required}"
    case "$DB_SCRIPTS_DIR" in mosip_*) ;; *) echo 'Unexpected schema directory' >&2; exit 1 ;; esac
    case "$DB_SCRIPTS_DIR" in *[!a-z0-9_]*) echo 'Invalid schema path' >&2; exit 1 ;; esac
    kit_consumer_dir="$kit_source_dir/db_scripts/$DB_SCRIPTS_DIR"
    test -f "$kit_consumer_dir/deploy.sh"
    ;;
  masterdata-loader)
    kit_consumer_dir="$kit_source_dir/mosip_master/xlsx"
    test -d "$kit_consumer_dir"
    ;;
esac

if test "$check_only" = --checkout-only; then
  git --version >&2
  printf '{"source_revision":"%s","source_path_verified":true,"upstream_executed":false}\n' "$KIT_SOURCE_COMMIT"
  exit 0
fi

case "$mode" in
  postgres-init)
    cd "$kit_consumer_dir"
    if test "$DB_SCRIPTS_DIR" = mosip_esignet; then
      # The pinned upstream script comments on the old mosip_idp name after
      # creating mosip_esignet. Change that one statement in this temporary
      # checkout only; refuse every other source revision or file change.
      test "$KIT_SOURCE_REPOSITORY" = https://github.com/mosip/esignet
      test "$KIT_SOURCE_COMMIT" = 4a1055b70c9c1c0ec764b92c9a02d38778d5f509
      printf '%s  %s\n' 243d1217fa1077c99e5cea1a4268ee9ac40e436f0a9eefe688ddd275d3f9d0ef db.sql | sha256sum -c - >&2
      sed 's/^COMMENT ON DATABASE mosip_idp IS /COMMENT ON DATABASE mosip_esignet IS /' db.sql > db.sql.kit
      mv db.sql.kit db.sql
    fi
    bash deploy.sh
    ;;
  masterdata-loader)
    : "${DB_HOST:?Database host is required}"
    : "${DB_PWD:?Database password is required}"
    : "${DB_USER:?Database user is required}"
    : "${DB_PORT:?Database port is required}"
    cd /home/mosip/lib
    python upload_masterdata.py "$DB_HOST" "$DB_PWD" admin "$kit_consumer_dir" \
      --db_user="$DB_USER" --db_port="$DB_PORT" --tables_file table_order
    ;;
esac
