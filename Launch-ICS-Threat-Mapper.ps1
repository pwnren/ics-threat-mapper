$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
if (Get-Command py -ErrorAction SilentlyContinue) { & py -3 "$PSScriptRoot\ics_mapper.py" }
elseif (Get-Command python -ErrorAction SilentlyContinue) { & python "$PSScriptRoot\ics_mapper.py" }
else { Write-Host 'Python 3.11 or newer is required. Install from python.org.'; Read-Host 'Press Enter to close' }
