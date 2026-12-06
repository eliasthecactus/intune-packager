#!/bin/sh
# Starts as root only to give the data folder to the app user (bind mounts like ./data:/data are often
# created by Docker as root), then runs the app as that user. With --user / user: it starts as that user.
set -e
APP_USER=packager
DATA="${DATA_DIR:-/data}"
if [ "$(id -u)" = "0" ]; then
  mkdir -p "$DATA"
  if ! find "$DATA" -xdev \( ! -user "$APP_USER" -o ! -group "$APP_USER" \) -exec chown "$APP_USER:$APP_USER" {} + 2>/dev/null; then
    echo "Warning: could not give $DATA to user $APP_USER (uid $(id -u "$APP_USER")); the app may not be able to write there" >&2
  fi
  exec setpriv --reuid="$(id -u "$APP_USER")" --regid="$(id -g "$APP_USER")" --init-groups "$@"
fi
exec "$@"
