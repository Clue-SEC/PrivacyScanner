# Turns off Remote Assistance and Delivery Optimization peer-to-peer sharing.
# Run as Administrator. Log is written next to this script.
$log = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'Disable-RemoteAssist-DO.log'
Start-Transcript -Path $log -Force | Out-Null
try {
    # 1. Remote Assistance: same as unticking "Allow Remote Assistance connections to this computer"
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' -Name fAllowToGetHelp -Value 0 -Type DWord
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' -Name fAllowFullControl -Value 0 -Type DWord
    Get-NetFirewallRule -DisplayGroup 'Remote Assistance' | Disable-NetFirewallRule
    "Remote Assistance: fAllowToGetHelp = " + (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance').fAllowToGetHelp
    "Remote Assistance firewall rules still enabled: " + @(Get-NetFirewallRule -DisplayGroup 'Remote Assistance' | Where-Object Enabled -eq 'True').Count

    # 2. Delivery Optimization: same as turning off "Allow downloads from other devices" in Settings.
    #    Mode 0 = download from Microsoft only, no uploading to / downloading from other PCs.
    #    The DoSvc service itself is left running because Windows Update and the Store need it.
    $do = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config'
    if (-not (Test-Path $do)) { New-Item -Path $do -Force | Out-Null }
    Set-ItemProperty -Path $do -Name DODownloadMode -Value 0 -Type DWord
    Restart-Service -Name DoSvc -Force -ErrorAction SilentlyContinue
    "Delivery Optimization: DODownloadMode = " + (Get-ItemProperty $do).DODownloadMode
    "DONE"
} catch {
    "ERROR: $_"
} finally {
    Stop-Transcript | Out-Null
}
