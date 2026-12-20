#!/bin/sh
set -e
if [ "$1" = "serve" ]; then
  loganalyzer db upgrade
  # На хостингах без консолі (Render free) демо-дані створюються під час
  # першого старту; --if-empty не повторює генерацію після перезапусків.
  if [ "${SEED_ON_START:-0}" = "1" ]; then
    loganalyzer seed --if-empty --lines "${SEED_LINES:-200000}" \
      || echo "seed: помилка, сервіс запускається без демо-даних" >&2
  fi
  exec loganalyzer serve --host 0.0.0.0 --port "${PORT:-8000}"
fi
exec loganalyzer "$@"
