$ErrorActionPreference = 'Stop'
$repatch = Join-Path $PSScriptRoot 'codex-repatch.ps1'
$fixture = Join-Path $PSScriptRoot ([guid]::NewGuid().ToString())
$diagnostic = '*core.longpaths=true*git config --global core.longpaths true*'
$nextCheck = 'Shipped binary not found:*'

function Assert-RepatchStop([string]$case, [string]$expected, [hashtable]$options = @{}) {
    try {
        & $repatch -Repo $fixture @options
    } catch {
        if ($_.Exception.Message -notlike $expected) { throw }
        Write-Output "PASS $case"
        return
    }
    throw "$case did not stop at the expected check."
}

$saved = @{}
foreach ($name in 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_NOSYSTEM', 'GIT_CONFIG_COUNT', 'GIT_CONFIG_PARAMETERS', 'GIT_DIR', 'APPDATA') {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name)
}
New-Item -ItemType Directory -Path $fixture | Out-Null
try {
    $env:GIT_CONFIG_GLOBAL = Join-Path $fixture 'global.gitconfig'
    $env:GIT_CONFIG_NOSYSTEM = '1'
    $env:GIT_CONFIG_COUNT = '0'
    $env:GIT_CONFIG_PARAMETERS = $null
    $env:GIT_DIR = $null
    $env:APPDATA = $fixture
    git init --quiet $fixture
    if ($LASTEXITCODE) { throw 'Cannot initialize fixture repository.' }

    Assert-RepatchStop 'unset' $diagnostic
    Assert-RepatchStop 'skip build' $nextCheck @{ SkipBuild = $true }
    Assert-RepatchStop 'restore' $nextCheck @{ Restore = $true }
    foreach ($value in 'false', 'true') {
        git config --file $env:GIT_CONFIG_GLOBAL core.longpaths $value
        if ($LASTEXITCODE) { throw 'Cannot configure fixture.' }
        $expected = if ($value -eq 'true') { $nextCheck } else { $diagnostic }
        Assert-RepatchStop "global $value" $expected
    }
    git -C $fixture config --local core.longpaths false
    if ($LASTEXITCODE) { throw 'Cannot configure local override.' }
    Assert-RepatchStop 'local false overrides global true' $diagnostic
} finally {
    foreach ($name in $saved.Keys) {
        Set-Item -LiteralPath "Env:$name" -Value $saved[$name]
    }
    Remove-Item -LiteralPath $fixture -Recurse -Force
}
