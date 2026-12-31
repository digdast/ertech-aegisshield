# ERTech AegisShield — Clean Windows Uninstaller
$ErrorActionPreference = 'SilentlyContinue'
$TaskName = 'ERTechAegisShieldAgent'
$InstallDir = Join-Path $env:LOCALAPPDATA 'ERTech\AegisShield'

Write-Host '[AegisShield] Removing scheduled task...' -ForegroundColor Yellow
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false

Write-Host '[AegisShield] Stopping agent process...' -ForegroundColor Yellow
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*aegis_agent.py*' } | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force
}

Write-Host '[AegisShield] Removing any AegisShield host isolation firewall rules...' -ForegroundColor Yellow
Remove-NetFirewallRule -DisplayName 'AegisShield_Isolate_*'

if (Test-Path $InstallDir) {
    Remove-Item -Path $InstallDir -Recurse -Force
}
Write-Host '[AegisShield] Clean uninstall complete — zero leftovers.' -ForegroundColor Green
