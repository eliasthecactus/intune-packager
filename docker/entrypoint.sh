#!/bin/sh
# Runs the app as the user "packager" (uid/gid 10001 by default), never as root.
#
# PUID / PGID: run as this uid/gid instead, e.g. the owner of a bind-mounted data folder (id -u / id -g on the
# host). Files in the data folder that belong to someone else are handed to that user, so it can write there.
# Started with --user / user: the app runs as that user and nothing is changed.
set -e
APP_USER=packager
DATA="${DATA_DIR:-/data}"

if [ "$(id -u)" != "0" ]; then
  exec "$@"
fi

case "${PUID:-}${PGID:-}" in
  *[!0-9]*) echo "PUID and PGID must be numbers" >&2; exit 1 ;;
esac
if [ "${PUID:-}" = "0" ] || [ "${PGID:-}" = "0" ]; then
  echo "PUID/PGID 0 (root) is not allowed: the app does not run as root" >&2
  exit 1
fi
if [ -n "${PGID:-}" ] && [ "$(id -g "$APP_USER")" != "$PGID" ]; then
  groupmod -o -g "$PGID" "$APP_USER"
fi
if [ -n "${PUID:-}" ] && [ "$(id -u "$APP_USER")" != "$PUID" ]; then
  usermod -o -u "$PUID" "$APP_USER"
fi
UID_=$(id -u "$APP_USER")
GID_=$(id -g "$APP_USER")

mkdir -p "$DATA"
if ! find "$DATA" -xdev \( ! -user "$UID_" -o ! -group "$GID_" \) -exec chown "$UID_:$GID_" {} + 2>/dev/null; then
  echo "Warning: could not give $DATA to uid $UID_ / gid $GID_; the app may not be able to write there (set PUID/PGID to the folder's owner)" >&2
fi
# the environment still says root: point HOME and USER at the app user (libraries look for files in ~)
HOME=$(getent passwd "$APP_USER" | cut -d: -f6)
export HOME USER="$APP_USER" LOGNAME="$APP_USER"
exec setpriv --reuid="$UID_" --regid="$GID_" --init-groups "$@"
