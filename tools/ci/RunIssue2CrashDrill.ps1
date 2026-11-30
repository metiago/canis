$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$root = Join-Path (Get-Location).Path 'target/issue2-crash-ci'
New-Item -ItemType Directory -Path $root -Force | Out-Null

try {
    $filesystem = ([System.IO.DriveInfo]::new([System.IO.Path]::GetPathRoot($root))).DriveFormat
} catch {
    $filesystem = 'unknown'
}
Write-Output "CANIS_CRASH_RUNNER filesystem=$filesystem path=$root"

foreach ($stage in @('old-moved', 'new-installed', 'returned')) {
    $directory = Join-Path $root "$stage-$([Guid]::NewGuid().ToString('N'))"
    foreach ($action in @('prepare', 'write', 'verify')) {
        $mavenArgs = @(
            '--batch-mode', '--no-transfer-progress', '-q', '-pl', 'server', '-am',
            '-Dtest=CrashDurabilityDrill', '-Dsurefire.failIfNoSpecifiedTests=false',
            "-Dcanis.crash.action=$action",
            "-Dcanis.crash.dir=$directory"
        )
        if ($action -ne 'prepare') {
            $mavenArgs += "-Dcanis.crash.stage=$stage"
        }
        if ($action -eq 'write') {
            $mavenArgs += '-Dcanis.crash.mode=halt'
        }

        $previousPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $output = & mvn @mavenArgs test 2>&1 | Out-String
            $result = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $previousPreference
        }
        if ($action -eq 'prepare') {
            if ($result -ne 0 -or $output -notmatch 'CANIS_CRASH_PREPARED') {
                Write-Output $output
                throw "Issue 2 preparation failed at $stage"
            }
        } elseif ($action -eq 'write') {
            if ($result -eq 0 -or $output -notmatch 'Process Exit Code: 77') {
                Write-Output $output
                throw "Issue 2 write did not halt at $stage"
            }
        } else {
            if ($result -ne 0 -or $output -notmatch "CANIS_CRASH_VERIFIED stage=$stage") {
                Write-Output $output
                throw "Issue 2 verification failed at $stage"
            }
        }
        Write-Output "CANIS_CRASH_$($action.ToUpperInvariant()) stage=$stage result=PASS"
    }
}
