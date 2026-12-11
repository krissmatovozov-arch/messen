#!/bin/bash
cd "$(dirname "$0")"
if ! command -v node >/dev/null; then
  echo "Не установлен Node.js. Скачай LTS с https://nodejs.org и запусти снова."
  exit 1
fi
[ -f node_modules/express/package.json ] || { rm -rf node_modules; npm install --omit=dev; }
echo "Мессенджер запущен: http://localhost:3000 (остановить: Ctrl+C)"
(sleep 2; open http://localhost:3000 2>/dev/null || xdg-open http://localhost:3000 2>/dev/null) &
node server.js
