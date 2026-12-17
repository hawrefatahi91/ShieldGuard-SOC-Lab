# ShieldGuard SOC Lab
# SG-001 - Encoded PowerShell Execution
# Author: Hawre Fatahi
# Authorized lab testing only

# Test A - Negative control
powershell.exe -NoProfile -Command "Write-Output 'SG001NegativeTest'"

# Test B - Positive control
$command = "Write-Output 'SG001PositiveTest'"
$encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($command))
powershell.exe -EncodedCommand $encoded