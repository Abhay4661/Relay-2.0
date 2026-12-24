@echo off
title Relay 2.0 App Launcher
start "" pythonw "%~dp0launch_app.py"
if errorlevel 1 python "%~dp0launch_app.py"
