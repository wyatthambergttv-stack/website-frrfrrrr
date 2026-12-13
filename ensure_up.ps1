$ErrorActionPreference = 'SilentlyContinue'
$dir = "C:\Users\wyatt\.config\opencode\.opencode\remote\server"
$sup = Join-Path $dir 'supervise.ps1'

# 1. Startup-folder shortcut so the tunnel comes back after any logon.
$startup = [Environment]::GetFolderPath('Startup')
$lnk = Join-Path $startup 'remote-supervisor.lnk'
$ws = New-Object -ComObject WScript.Shell
$s = $ws.CreateShortcut($lnk)
$s.TargetPath = (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')
$s.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$sup`""
$s.WorkingDirectory = $dir
$s.WindowStyle = 7
$s.Save()
"shortcut: $lnk"

# 2. Kill duplicates, then run the supervisor detached.
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
  Where-Object { $_.CommandLine -like '*supervise.ps1*' -and $_.ProcessId -ne $PID } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force }

Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') `
  -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',$sup `
  -WorkingDirectory $dir -WindowStyle Hidden

Start-Sleep -Seconds 10
"== procs =="
Get-Process node,ngrok -ErrorAction SilentlyContinue | Select Id,ProcessName,StartTime | Format-Table -AutoSize
"== health =="
try { (Invoke-WebRequest -Uri 'http://127.0.0.1:8080/health' -UseBasicParsing -TimeoutSec 6).Content } catch { "health failed: $_" }
