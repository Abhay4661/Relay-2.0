# Creates a Windows Desktop shortcut named "Relay 2.0" that launches the standalone desktop app window.
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$desktop = [Environment]::GetFolderPath("Desktop")
$lnkPath = Join-Path $desktop "Relay 2.0.lnk"
$ws = New-Object -ComObject WScript.Shell
$sc = $ws.CreateShortcut($lnkPath)
$sc.TargetPath = Join-Path $root "Relay_2.0_App.bat"
$sc.WorkingDirectory = $root
$sc.Description = "Relay 2.0 — Standalone Agentic AI Desktop App"
$sc.WindowStyle = 7
$sc.Save()
Write-Host "Shortcut created: $lnkPath"
