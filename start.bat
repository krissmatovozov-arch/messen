@echo off
chcp 65001 >nul
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 goto nonode
if not exist "node_modules\express\package.json" (
  echo Устанавливаю, подожди минуту...
  if exist node_modules rmdir /s /q node_modules
  call npm install --omit=dev
  if errorlevel 1 goto npmfail
)
if not exist "node_modules\express\package.json" goto npmfail
echo.
echo Мессенджер запущен: http://localhost:3000
echo Это окно не закрывай, пока пользуешься. Остановить: Ctrl+C
echo.
start "" http://localhost:3000
node server.js
pause
exit /b
:npmfail
echo.
echo Установка не удалась. Сфотографируй это окно и пришли мне.
pause
exit /b
:nonode
echo Не установлен Node.js.
echo Сейчас откроется сайт: скачай зелёную кнопку LTS, установи, потом запусти start.bat ещё раз.
start "" https://nodejs.org
pause
