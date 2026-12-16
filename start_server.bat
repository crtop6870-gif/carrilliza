@echo off
cd /d "%~dp0"
set PORT=8080
set ADMIN_TOKEN=cambia-esto-por-un-token-largo
set LANDING_TOKEN=land-44401bb0ea90
set LICENSE_HOURS=4
rem cuando lo tengas en internet cambia BASE_URL por tu dominio https
set BASE_URL=http://127.0.0.1:8080
python server.py
pause
