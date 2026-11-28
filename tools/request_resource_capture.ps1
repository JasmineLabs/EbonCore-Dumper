param(
    [string]$Capture = '',
    [string]$Scenario = '',
    [string]$Step = '',
    [string]$Label = '',
    [string]$Target = '',
    [string]$Category = ''
)
$ErrorActionPreference = 'Stop'
$Root = Split-Path $PSScriptRoot -Parent
if (-not $Capture) {
    $Capture = (Get-ChildItem -LiteralPath (Join-Path $Root 'out\reflection') -Directory |
        Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'resource_hotkey_state.json') } |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
}
if (-not $Capture) { throw 'No F10 listener found. Start the updated Dumper and wait for F10 ready.' }
$Marker = Get-Item -LiteralPath (Join-Path $Capture 'resource_hotkey_state.json')
$State = Get-Content -LiteralPath $Marker.FullName -Raw | ConvertFrom-Json
if ($State.format -ne 'EbonResourceHotkey-v1' -or $State.status -notin 'armed', 'running') {
    throw 'Wait for the F10 listener to be ready.'
}
$Game = Get-Process -Id $State.process_id -ErrorAction SilentlyContinue
if (-not $Game -or ($Game.StartTime -and $Game.StartTime.ToUniversalTime() -gt $Marker.LastWriteTimeUtc)) {
    throw 'That F10 session has ended. Select the current capture directory.'
}
$Fields = [ordered]@{scenario = $Scenario; step = $Step; label = $Label; target = $Target; category = $Category}
$Lines = foreach ($Entry in $Fields.GetEnumerator()) {
    if ($Entry.Value -match '[\x00-\x1f]') { throw "Invalid control character in $($Entry.Key)." }
    if ($Entry.Value) { "$($Entry.Key)=$($Entry.Value)" }
}
$Text = $Lines -join "`n"
if ([System.Text.Encoding]::UTF8.GetByteCount($Text) -gt 4096) { throw 'F10 request exceeds 4 KiB.' }
$RequestPath = Join-Path $Capture 'resource_capture.request'
$PendingPath = Join-Path $Capture ("resource_capture_" + [guid]::NewGuid() + ".tmp")
try {
    [System.IO.File]::WriteAllText($PendingPath, $Text, [System.Text.UTF8Encoding]::new($false))
    [System.IO.File]::Move($PendingPath, $RequestPath)
} finally {
    [System.IO.File]::Delete($PendingPath)
}
if ($State.status -eq 'running') { Write-Host 'The request is queued behind the current F10 capture.' }
Write-Host "Requested resource capture in $Capture."
Write-Host 'Results appear in resources\res_N\resource_state.json.'
