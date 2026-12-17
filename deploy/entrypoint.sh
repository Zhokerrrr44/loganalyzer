#!/bin/sh
# Перед запуском API застосовує міграції; інші команди передаються CLI без змін.
set -e
if [ "$1" = "serve" ]; then
  loganalyzer db upgrade
  exec loganalyzer serve --host 0.0.0.0 --port "${PORT:-8000}"
fi
exec loganalyzer "$@"
