@echo off
title Relay 2.0
cd /d "%~dp0"
start "" "http://127.0.0.1:8765"
python app.py
pause
