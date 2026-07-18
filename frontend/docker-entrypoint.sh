#!/bin/sh
# Generate /usr/share/nginx/html/env-config.js from runtime env so a
# single image works in any deployment without a rebuild.
#
#   WOLFEE_API_BASE   — base for /api/* (default: empty = same origin)
#
# Optional. Empty value falls back to relative paths, which is what the
# bundled docker-compose stack uses.
set -eu

config_path="/usr/share/nginx/html/env-config.js"

cat > "$config_path" <<EOF
window.WOLFEE_CONFIG = {
  apiBase:   "${WOLFEE_API_BASE:-}"
};
EOF

echo "[entrypoint] wrote $config_path (apiBase='${WOLFEE_API_BASE:-}')"

exec "$@"
