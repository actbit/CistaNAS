# Ephemeral GitHub-hosted runner only. Do not run this driver-install step on a personal PC.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$qaRef = $env:GITHUB_REF
if ($qaRef -eq 'refs/heads/test/v8-risk-native-verified') {
    if ($env:CISTANAS_QA_WINDOWS_PROFILE -notin @('native-folder-create','cross-volume')) {
        throw 'Explicit integrated Windows qualification profile required.'
    }
    $qaRef = "refs/heads/test/v8-risk-$($env:CISTANAS_QA_WINDOWS_PROFILE)"
}
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or -not ($qaRef -eq 'refs/heads/qa/v8-mixed-pg-hosted-windows' -or $qaRef -eq 'refs/heads/qa/v8-namespace-unrelated-read' -or $qaRef -eq 'refs/heads/test/v8-risk-native-boundaries' -or $qaRef -eq 'refs/heads/test/v8-risk-native-random' -or $qaRef -eq 'refs/heads/test/v8-risk-native-truncate' -or $qaRef -eq 'refs/heads/test/v8-risk-native-noop-overflow' -or $qaRef -eq 'refs/heads/test/v8-risk-native-handles' -or $qaRef -eq 'refs/heads/test/v8-risk-native-identical' -or $qaRef -eq 'refs/heads/test/v8-risk-native-open-move' -or $qaRef -eq 'refs/heads/test/v8-risk-native-conflict' -or $qaRef -eq 'refs/heads/test/v8-risk-native-move-save' -or $qaRef -eq 'refs/heads/test/v8-risk-native-delete-save' -or $qaRef -eq 'refs/heads/test/v8-risk-native-folder-create' -or $qaRef -eq 'refs/heads/test/v7-risk-native-boundaries' -or $qaRef -eq 'refs/heads/test/v8-risk-windows-pinned-read' -or $qaRef -eq 'refs/heads/test/v8-risk-cross-volume' -or ($qaRef -eq 'refs/heads/master' -and $env:GITHUB_EVENT_NAME -eq 'workflow_dispatch')) -or -not $env:RUNNER_TEMP) {
    throw 'This qualification requires a disposable GitHub-hosted Windows runner.'
}
$root = Join-Path $env:RUNNER_TEMP ('cistanas-pg-native-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$results = Join-Path $env:GITHUB_WORKSPACE 'artifacts/native-pg-windows'
New-Item -ItemType Directory -Path $results -Force | Out-Null
$pgbin = $env:PGBIN
if (-not $pgbin -or -not (Test-Path (Join-Path $pgbin 'initdb.exe'))) {
    throw 'The runner preinstalled PostgreSQL 17 binaries are unavailable.'
}
function Run-Native([string]$exe, [string[]]$arguments) {
    & $exe @arguments
    if ($LASTEXITCODE -ne 0) { throw "Native command failed: $([IO.Path]::GetFileName($exe)), exit $LASTEXITCODE" }
}
$pgversion = & (Join-Path $pgbin 'postgres.exe') --version
if ($LASTEXITCODE -ne 0 -or $pgversion -notmatch 'PostgreSQL\) 17\.') { throw 'Expected runner PostgreSQL 17.' }
Write-Output $pgversion
function Download-Verified([string]$url, [string]$file, [string]$sha256) {
    Invoke-WebRequest -Uri $url -OutFile $file
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash -ne $sha256) {
        throw 'Official release SHA-256 mismatch.'
    }
}
$msi = Join-Path $root 'Dokan_x64.msi'
Download-Verified 'https://github.com/dokan-dev/dokany/releases/download/v2.3.1.1000/Dokan_x64.msi' $msi '69FF8CB37BFEC3A75921C85FFD1C6370B50A9EC4ECEF2CF3A009D488DCBF5465'
if ((Get-AuthenticodeSignature -LiteralPath $msi).Status -ne 'Valid') { throw 'Dokan MSI signature invalid.' }
$installer = Start-Process -FilePath "$env:WINDIR\System32\msiexec.exe" -ArgumentList @('/i', ('"' + $msi + '"'), '/quiet', '/norestart') -Wait -PassThru
if ($installer.ExitCode -ne 0) { throw "Dokan installer exited $($installer.ExitCode); no reboot or signature bypass attempted." }
if (-not (Test-Path "$env:WINDIR\System32\drivers\dokan2.sys")) { throw 'Dokan driver missing.' }
Write-Output 'QA_HOSTED_DOKAN_SIGNED_INSTALL'
$zip = Join-Path $root 'seaweed.zip'
Download-Verified 'https://github.com/seaweedfs/seaweedfs/releases/download/4.58/windows_amd64.zip' $zip 'BADE11E36F4431227C091F10095384FC095C58A6D8BCDB5F7824B08EE31AD039'
$seaweed = Join-Path $root 'seaweed'
Expand-Archive -LiteralPath $zip -DestinationPath $seaweed
$weed = Join-Path $seaweed 'weed.exe'
if (-not (Test-Path $weed -PathType Leaf)) { throw 'Verified SeaweedFS archive lacks weed.exe.' }
$ports = [System.Collections.Generic.List[System.Net.Sockets.TcpListener]]::new()
try {
    $chosen = @(1..9 | ForEach-Object {
        do {
            $p = Get-Random -Minimum 49152 -Maximum 65536
            $listener = [System.Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $p)
            try { $listener.Start(); $ok = $true } catch { $ok = $false }
        } until ($ok)
        $ports.Add($listener)
        $p
    })
}
finally { foreach ($listener in $ports) { $listener.Stop() } }
$pgPort,$master,$masterGrpc,$filer,$filerGrpc,$volume,$volumeGrpc,$s3,$s3Grpc = $chosen
$pgdata = Join-Path $root 'pgdata'
$weeddata = Join-Path $root 'weeddata'
New-Item -ItemType Directory -Path $weeddata | Out-Null
$password = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
$access = 'fixture-' + [Guid]::NewGuid().ToString('N')
$secret = 'fixture-' + [Guid]::NewGuid().ToString('N')
foreach ($value in @($password,$access,$secret)) { Write-Output "::add-mask::$value" }
$pwfile = Join-Path $root 'pg-password.txt'
[IO.File]::WriteAllText($pwfile,$password + [Environment]::NewLine,[Text.UTF8Encoding]::new($false))
# Only a fresh cluster is used; no existing PostgreSQL service or data path touched.
foreach ($key in @(Get-ChildItem Env:PG* | Select-Object -ExpandProperty Name)) {
    if ($key -ne 'PGBIN') { Remove-Item "Env:$key" }
}
$pgStarted = $false
$weedProcess = $null
try {
    Run-Native (Join-Path $pgbin 'initdb.exe') @('-D',$pgdata,'-U','fixture','--auth-host=scram-sha-256','--auth-local=scram-sha-256',("--pwfile=$pwfile"))
    Remove-Item -LiteralPath $pwfile
    Run-Native (Join-Path $pgbin 'pg_ctl.exe') @('start','-D',$pgdata,'-l',(Join-Path $root 'postgres.log'),'-o',"-h 127.0.0.1 -p $pgPort",'-w','-t','45')
    $pgStarted = $true
    $env:PGPASSWORD = $password
    Run-Native (Join-Path $pgbin 'createdb.exe') @('-h','127.0.0.1','-p',"$pgPort",'-U','fixture','backup_src')
    Remove-Item Env:PGPASSWORD
    $env:AWS_ACCESS_KEY_ID = $access
    $env:AWS_SECRET_ACCESS_KEY = $secret
    $env:AWS_SESSION_TOKEN = $null
    $weedArgs = @('mini',('-dir="' + $weeddata + '"'),'-ip=127.0.0.1','-ip.bind=127.0.0.1',
        "-master.port=$master","-master.port.grpc=$masterGrpc","-filer.port=$filer","-filer.port.grpc=$filerGrpc",
        "-volume.port=$volume","-volume.port.grpc=$volumeGrpc","-s3.port=$s3","-s3.port.grpc=$s3Grpc",
        '-master.telemetry=false','-webdav=false','-admin.ui=false','-vector=false','-mq.broker=false',
        '-s3.port.iceberg=0','-s3.port.lance=0','-s3.autoCreateBucket=false','-bucket=paired-multi-fixture')
    $weedProcess = Start-Process -FilePath $weed -ArgumentList $weedArgs -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $root 'weed-out.log') -RedirectStandardError (Join-Path $root 'weed-error.log')
    $ready = $false
    for ($i=0; $i -lt 30; $i++) {
        if ($weedProcess.HasExited) { throw 'SeaweedFS fixture exited prematurely.' }
        & curl.exe --silent --fail --max-time 2 --aws-sigv4 'aws:amz:us-east-1:s3' --user "$($access):$secret" "http://127.0.0.1:$s3/paired-multi-fixture" --output NUL
        if ($LASTEXITCODE -eq 0) { $ready=$true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) { throw 'SeaweedFS isolated bucket not ready.' }
    $env:CISTANAS_QA_PAIRED_PG = "Host=127.0.0.1;Port=$pgPort;Database=backup_src;Username=fixture;Password=$password;Pooling=false"
    $env:CISTANAS_QA_PAIRED_PG_NATIVE_BIN = $pgbin
    $env:CISTANAS_QA_PAIRED_PG_NATIVE_DATADIR = $pgdata
    $env:CISTANAS_QA_PAIRED_PG_CONTAINER = $null
    $env:CISTANAS_QA_PAIRED_SEAWEED = "http://127.0.0.1:$s3/"
    $env:CISTANAS_QA_PAIRED_SEAWEED_ACCESS = $access
    $env:CISTANAS_QA_PAIRED_SEAWEED_SECRET = $secret
    $env:CISTANAS_QA_V8_PAIR_PROGRAM_DLL = Join-Path $env:GITHUB_WORKSPACE 'CistaNAS.Web/bin/Release/net10.0/CistaNAS.Web.dll'
    $env:CISTANAS_QA_PG_GUI_PROJECT = Join-Path $env:GITHUB_WORKSPACE 'CistaNAS.Tests/CistaNAS.Tests.csproj'
    $env:CISTANAS_QA_PG_GUI_CONFIGURATION = 'Release'
    $env:CISTANAS_QA_PG_GUI_RESULTS = $results
    $env:CISTANAS_QA_PG_WINDOWS_MIXED = '1'
    if ($qaRef -eq 'refs/heads/qa/v8-mixed-pg-hosted-windows' -or $qaRef -eq 'refs/heads/master') {
        $env:CISTANAS_QA_PG_R129_ACTIVE_CAPTURE = '1'
        $env:CISTANAS_QA_PG_R139_RESTORE_AUTH = '1'
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-cross-volume') {
        $env:CISTANAS_QA_PG_RISK_CROSS_VOLUME = '1'
        $env:CISTANAS_QA_PG_RISK_CROSS_VOLUME_NATIVE = '1'
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-windows-pinned-read') {
        $env:CISTANAS_QA_PG_WINDOWS_RISK_PINNED_READ = '1'
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-boundaries') {
        $env:CISTANAS_QA_PG_WINDOWS_RISK_BOUNDARIES = '1'
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-random') {
        $env:CISTANAS_QA_PG_WINDOWS_RISK_RANDOM = '1'
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-truncate') {
        $env:CISTANAS_QA_PG_WINDOWS_RISK_TRUNCATE = '1'
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-handles') {
        $env:CISTANAS_QA_PG_WINDOWS_RISK_HANDLES = '1'
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-open-move') {
        $env:CISTANAS_QA_PG_WINDOWS_RISK_OPEN_MOVE = '1'
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-conflict') {
        $env:CISTANAS_QA_PG_WINDOWS_RISK_CONFLICT = '1'
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-move-save') {
        $env:CISTANAS_QA_PG_WINDOWS_RISK_MOVE_SAVE = '1'
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-delete-save') {
        $env:CISTANAS_QA_PG_WINDOWS_RISK_DELETE_SAVE = '1'
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-folder-create') {
        $env:CISTANAS_QA_PG_WINDOWS_RISK_FOLDER_CREATE = '1'
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-noop-overflow' -or $qaRef -eq 'refs/heads/test/v8-risk-native-identical') {
        $env:CISTANAS_QA_PG_WINDOWS_RISK_NOOP_OVERFLOW = '1'
    }
    if ($qaRef -eq 'refs/heads/test/v7-risk-native-boundaries') {
        $env:CISTANAS_QA_PG_NATIVE_V7_BOUNDARIES = '1'
        $env:CISTANAS_QA_PG_RISK_MALFORMED = '1'
    }
    $testArgs = @('test','CistaNAS.StorageTests/CistaNAS.StorageTests.csproj','--no-build','-c','Release','-p:V8PgNativeQualification=true',
        '--filter','FullyQualifiedName=CistaNAS.StorageTests.V8SignedNamespaceRestoreTests.PostgreSqlSeaweedStoppedPairIncludesEveryIndependentlyPinnedVolume',
        '--logger','"console;verbosity=normal"','--logger','"trx;LogFileName=pg-stock-windows.trx"','--results-directory',('"' + $results + '"'))
    # Dedicated child console is required for target process-group Ctrl+Break.
    $test = Start-Process -FilePath (Get-Command dotnet).Source -ArgumentList $testArgs -WorkingDirectory $env:GITHUB_WORKSPACE -PassThru -Wait -RedirectStandardOutput (Join-Path $root 'test-out.log') -RedirectStandardError (Join-Path $root 'test-error.log')
    Get-Content -LiteralPath (Join-Path $root 'test-out.log')
    Get-Content -LiteralPath (Join-Path $root 'test-error.log')
    if ($test.ExitCode -ne 0) { throw "Native PG qualification exited $($test.ExitCode)." }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-folder-create') {
        dotnet test CistaNAS.Tests/CistaNAS.Tests.csproj --no-build -c Release --filter "FullyQualifiedName=CistaNAS.Tests.V8DokanManagedReadOnlyTests.NormalResolvedOwnerSessionManagedRandomCreateMoveDeleteAndReopen" --logger "trx;LogFileName=namespace-managed-dokan.trx" --results-directory $results
        if ($LASTEXITCODE -ne 0) { throw 'Managed directory access regression failed.' }
        $managed = Get-Content (Join-Path $results 'namespace-managed-dokan.trx') -Raw
        if (-not $managed.Contains('V8_DOKAN_DIRECTORY_ADD_SUBDIRECTORY_OPEN_NOT_FILE_APPEND')) { throw 'Missing managed directory metadata access proof.' }
    }
    $report = Get-Content (Join-Path $results 'pg-stock-windows.trx') -Raw
    if ($qaRef -eq 'refs/heads/qa/v8-mixed-pg-hosted-windows' -or $qaRef -eq 'refs/heads/master') {
        if (-not $report.Contains('V8_R139_PG_INDEPENDENT_CLOSED_RESTORE EXACT_PAIRED_DATA COPIED_CLAIM_PREPARE_REFUSED ORDINARY_BEFORE_LISTEN BOTH_DB_AND_STORES_UNCHANGED')) { throw 'Missing independent restored closed claim refusal proof.' }
        if (-not $report.Contains('V8_R129_PG_ACTUAL_G2_FIRST_ORDINAL_ACK_HELD G1_CURRENT NO_READY_NO_RECEIPT OPERATOR_STOP_NOT_CONFIRMED NO_CAPTURE DB_BOTH_STORES_CLAIM_UNCHANGED')) {
            throw 'Missing actual in-flight backup refusal and unchanged DB, stores and claim proof.'
        }
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-cross-volume') {
        foreach ($g in 1,2) {
            if (-not $report.Contains("V8_RISK_CROSS_VOLUME_NATIVE ID=R-080 PLATFORM=WINDOWS PARALLEL_GENERATION=$g TWO_MOUNTS_DETACHED")) { throw 'Missing two distinct native mounts' }
        }
        if (-not $report.Contains('V8_RISK_CROSS_VOLUME ID=R-080 DISTINCT_IDS BOTH_VOLUMES_INDEPENDENT_G1_G2 EXACT_RECEIPTS')) { throw 'Missing independent pair restoration' }
    }
    $gui = Get-Content (Join-Path $results 'pg-stock-native-gui.trx') -Raw
    foreach ($marker in @('V8_PG_NATIVE_DISPOSABLE_CLUSTER_CONFIRMED','V8_PG_NATIVE_GUI_CONNECT_LOGIN_CREATE_SPARSE_REMOUNT_LOGOUT','V8_PG_NATIVE_GUI_INDEPENDENT_RESTORE')) {
        if (-not $report.Contains($marker)) { throw "Missing $marker" }
    }
    if (-not $gui.Contains('V8_PG_NORMAL_GUI_WINDOWS_DOKAN_STRICT')) { throw 'No native Dokan proof.' }
    $mixedGui = Get-Content (Join-Path $results 'pg-mixed-windows-native-gui.trx') -Raw
    foreach ($marker in @('V8_MIXED_WINDOWS_DEFAULT_V7_ROW_VISIBLE LEGACY_CREATE_EXPLICIT','V8_MIXED_WINDOWS_DOKAN_G1_G2_G3')) {
        if (-not $mixedGui.Contains($marker)) { throw "Missing $marker" }
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-windows-pinned-read') {
        if ($mixedGui -notmatch 'V8_RISK_NATIVE_PINNED_EXTERNAL_COMMIT SAVE=[0-9a-f]{32} G2') { throw 'Missing independent login G2 commit' }
        if ($mixedGui -notmatch 'V8_RISK_NATIVE_PINNED_READ G1=[0-9A-F]{64} NEW_G2=[0-9A-F]{64} BYTES=17825829') { throw 'Missing pinned native old and reopened new full SHA' }
    }
    $native = [regex]::Match($report,'V8_MIXED_NATIVE_WINDOWS_DOKAN_G1_G2_G3_RELOGIN EXPECTED_SHA=([0-9A-F]{64})')
    $restored = [regex]::Match($report,'V8_MIXED_NATIVE_WINDOWS_RESTORED_G3_ONE_CHANGED FULL_SHA=([0-9A-F]{64})')
    if (-not $native.Success -or -not $restored.Success -or $native.Groups[1].Value -ne $restored.Groups[1].Value -or $restored.Groups[1].Value -ne "C25D5EA444B5192BEEBACCC7F4E8CB485A86572DD8D68A42353EA2F9B16C9851") {
        throw 'Mixed native and independent restore full SHA must agree.'
    }
    & dotnet test CistaNAS.Tests/CistaNAS.Tests.csproj --no-build -c Release --filter 'FullyQualifiedName=CistaNAS.Tests.V8DokanManagedReadOnlyTests.NormalResolvedOwnerSessionNativeDriverRandomCreateMoveDeleteAndReopen' --logger 'trx;LogFileName=namespace-native-dokan.trx' --results-directory $results
    if ($LASTEXITCODE -ne 0) { throw 'Native unrelated-handle namespace qualification failed.' }
    $namespaceNative = Get-Content (Join-Path $results 'namespace-native-dokan.trx') -Raw
    if (-not $namespaceNative.Contains('V8_NAMESPACE_RISK_DOKAN_NATIVE_MOVE_REPLACE_UNLINK_UNRELATED_PINNED_READ')) { throw 'No native unrelated-handle namespace proof.' }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-boundaries') {
        $boundaryGui = Get-Content -Raw -LiteralPath (Join-Path $results 'pg-mixed-windows-native-gui.trx')
        foreach ($i in 1..8) {
            $risk = 'R-{0:D3}' -f $i
            foreach ($iteration in 0..2) {
                if ($boundaryGui -notmatch "V8_RISK_NATIVE_SIZE ID=$risk BYTES=[0-9]+ SHA=[0-9A-F]{64} ITERATION=$iteration EOF") { throw "Missing native boundary $risk iteration $iteration" }
            }
            if ($report -notmatch "V8_RISK_NATIVE_SIZE_RESTORED ID=$risk BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing independent boundary $risk" }
            if ($report -notmatch "V8_RISK_NATIVE_SIZE_HTTPS ID=$risk BYTES=[0-9]+ SHA=[0-9A-F]{64} EOF") { throw "Missing direct HTTPS boundary $risk" }
        }
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-random') {
        foreach ($risk in @('021','022','023','024','025','026','027','029')) {
            foreach ($iteration in 0..2) {
                if ($mixedGui -notmatch "V8_RISK_RANDOM_NATIVE ID=R-$risk ITERATION=$iteration BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing random native $risk $iteration" }
            }
            $generations = if ($risk -eq '026') { @(1,2) } else { @(1,2,3) }
            foreach ($generation in $generations) {
                if ($report -notmatch "V8_RISK_RANDOM_RESTORED ID=R-$risk GENERATION=$generation BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing random restore $risk $generation" }
            }
            if ($report -notmatch "V8_RISK_RANDOM_HTTPS ID=R-$risk GENERATION=[23] BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing random direct HTTPS $risk" }
        }
        if (-not $report.Contains('V8_RISK_RANDOM_NOOP ID=R-026 GENERATION=2 NO_DELTA_ADMISSION')) { throw 'Missing no-op proof' }
        foreach ($pair in @('021:1','022:0,1','023:2','024:0','025:5','027:2','029:2,3')) {
            $risk, $ordinals = $pair.Split(':')
            if (-not $report.Contains("V8_RISK_RANDOM_CHANGED ID=R-$risk ORDINALS=$ordinals")) { throw "Missing changed ordinal proof $risk" }
        }
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-truncate') {
        foreach ($risk in @('030','031','032','033','034')) {
            foreach ($iteration in 0..2) {
                if ($mixedGui -notmatch "V8_RISK_RANDOM_NATIVE ID=R-$risk ITERATION=$iteration BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing truncate native $risk $iteration" }
            }
            foreach ($generation in 1..3) {
                if ($report -notmatch "V8_RISK_RANDOM_RESTORED ID=R-$risk GENERATION=$generation BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing truncate restore $risk $generation" }
            }
            if ($report -notmatch "V8_RISK_RANDOM_HTTPS ID=R-$risk GENERATION=3 BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing truncate direct HTTPS $risk" }
        }
        foreach ($pair in @('030:0,1','031:0','032:','033:0,1,2','034:0')) {
            $risk, $ordinals = $pair.Split(':')
            if ($report -notmatch "(?m)V8_RISK_RANDOM_CHANGED ID=R-$risk ORDINALS=$ordinals(?:&#xD;|\r)?$") { throw "Missing truncate changed ordinal $risk" }
        }
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-handles') {
        foreach ($risk in @('028','035','036','037')) {
            foreach ($iteration in 0..2) {
                if ($mixedGui -notmatch "V8_RISK_RANDOM_NATIVE ID=R-$risk ITERATION=$iteration BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing handle native $risk $iteration" }
            }
            foreach ($generation in 1..3) {
                if ($report -notmatch "V8_RISK_RANDOM_RESTORED ID=R-$risk GENERATION=$generation BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing handle restore $risk $generation" }
            }
            if ($report -notmatch "V8_RISK_RANDOM_HTTPS ID=R-$risk GENERATION=3 BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing handle direct HTTPS $risk" }
        }
        foreach ($pair in @('028:1','035:1','036:1','037:1')) {
            $risk, $ordinals = $pair.Split(':')
            if ($report -notmatch "(?m)V8_RISK_RANDOM_CHANGED ID=R-$risk ORDINALS=$ordinals(?:&#xD;|\r)?$") { throw "Missing handle changed ordinal $risk" }
        }
        foreach ($marker in @('V8_RISK_HANDLE_EMPTY_APPEND_SAME_HANDLE','V8_RISK_HANDLE_TWO_FSYNC_SAME_HANDLE','V8_RISK_HANDLE_CLOSE_ONLY_REOPEN','V8_RISK_HANDLE_FLUSH_PEER_READ_BEFORE_CLOSE','V8_RISK_HANDLE_DIRTY_PEER_DENIED')) {
            if (-not $mixedGui.Contains($marker)) { throw "Missing $marker" }
        }
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-open-move') {
        foreach ($risk in @('041','042')) {
            foreach ($iteration in 0..2) {
                if ($mixedGui -notmatch "V8_RISK_RANDOM_NATIVE ID=R-$risk ITERATION=$iteration BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing handle native $risk $iteration" }
            }
            foreach ($generation in 1..3) {
                if ($report -notmatch "V8_RISK_RANDOM_RESTORED ID=R-$risk GENERATION=$generation BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing handle restore $risk $generation" }
            }
            if ($report -notmatch "V8_RISK_RANDOM_HTTPS ID=R-$risk GENERATION=3 BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing handle direct HTTPS $risk" }
        }
        foreach ($pair in @('041:1','042:1')) {
            $risk, $ordinals = $pair.Split(':')
            if ($report -notmatch "(?m)V8_RISK_RANDOM_CHANGED ID=R-$risk ORDINALS=$ordinals(?:&#xD;|\r)?$") { throw "Missing handle changed ordinal $risk" }
        }
        foreach ($marker in @('V8_RISK_OPEN_WRITER_RENAME_DIRTY_FLUSH_NEW_NAME_ONLY','V8_RISK_OPEN_WRITER_UNLINK_DENIED_ORIGINAL_PRESERVED')) {
            if (-not $mixedGui.Contains($marker)) { throw "Missing $marker" }
        }
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-folder-create') {
        foreach ($iteration in 0..2) {
            if ($mixedGui -notmatch "V8_RISK_RANDOM_NATIVE ID=R-076 ITERATION=$iteration BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing folder-create native iteration $iteration" }
        }
        foreach ($generation in 1..3) {
            if ($report -notmatch "V8_RISK_RANDOM_RESTORED ID=R-076 GENERATION=$generation BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing folder-create restore $generation" }
        }
        if (-not $mixedGui.Contains('V8_RISK_NATIVE_FOLDER_CREATE ID=R-076 DIRTY_CHILD_FIRST PARENT_MOVE_EXPLICIT_CONFLICT CHILD_G1_CONFIRMED')) { throw "Missing dirty-first folder race" }
        if (-not $mixedGui.Contains('V8_RISK_NATIVE_FOLDER_CREATE ID=R-076 PARENT_MOVE_FIRST STALE_CHILD_CREATE_EXPLICIT_ERROR')) { throw "Missing move-first folder race" }
        if (-not $report.Contains('V8_RISK_NATIVE_FOLDER_CREATE_RESTORED ID=R-076 STABLE_PARENT NEW_PATH_ONLY EXACT_G1_G2_G3_RECEIPTS NO_STALE_CHILD')) { throw "Missing folder race independent restore" }
        if ($report -notmatch 'V8_RISK_RANDOM_HTTPS ID=R-076 GENERATION=3 BYTES=[0-9]+ SHA=[0-9A-F]{64}') { throw "Missing folder-create fresh HTTPS" }
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-delete-save') {
        foreach ($iteration in 0..2) {
            if ($mixedGui -notmatch "V8_RISK_RANDOM_NATIVE ID=R-075 ITERATION=$iteration BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing delete-save native iteration $iteration" }
        }
        foreach ($generation in 1..3) {
            if ($report -notmatch "V8_RISK_RANDOM_RESTORED ID=R-075 GENERATION=$generation BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing delete-save restore $generation" }
        }
        if ([regex]::Matches($mixedGui, 'V8_RISK_NATIVE_CONCURRENT_WINDOWS_CLOSE_FAILURE_SIGNAL').Count -ne 1) { throw "Missing actual failed-close signal" }
        if (-not $mixedGui.Contains('V8_RISK_NATIVE_DELETE_SAVE ID=R-075 PEER_DIRTY_BEFORE_UNLINK SAME_NAME_RECREATED STALE_FLUSH_IO_ERROR NEW_BYTES_ONLY FRESH_PEER_REMOUNT')) { throw "Missing delete-save native race" }
        if (-not $report.Contains('V8_RISK_NATIVE_DELETE_SAVE_RESTORED ID=R-075 DISTINCT_FILE_IDS OLD_TOMBSTONE_EXACT_G1 NEW_EXACT_G1_G2_G3 NO_STALE_ADMISSION')) { throw "Missing delete-save independent restore" }
        if ($report -notmatch 'V8_RISK_NATIVE_DELETE_SAVE_OLD_RESTORED ID=R-075 GENERATION=1 BYTES=2097153 SHA=[0-9A-F]{64}') { throw "Missing old terminal full SHA restore" }
        if ($report -notmatch 'V8_RISK_RANDOM_HTTPS ID=R-075 GENERATION=3 BYTES=[0-9]+ SHA=[0-9A-F]{64}') { throw "Missing delete-save fresh HTTPS" }
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-move-save') {
        foreach ($iteration in 0..2) {
            if ($mixedGui -notmatch "V8_RISK_RANDOM_NATIVE ID=R-074 ITERATION=$iteration BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing move-save native iteration $iteration" }
        }
        foreach ($generation in 1..3) {
            if ($report -notmatch "V8_RISK_RANDOM_RESTORED ID=R-074 GENERATION=$generation BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing move-save restore $generation" }
        }
        if (-not $mixedGui.Contains('V8_RISK_NATIVE_MOVE_SAVE ID=R-074 PEER_DIRTY_BEFORE_RENAME SAME_ID_SAVE NEW_NAME_ONLY FRESH_PEER_REMOUNT')) { throw "Missing move-save native race" }
        if (-not $report.Contains('V8_RISK_NATIVE_MOVE_SAVE_RESTORED ID=R-074 SAME_ID EXACT_G1_G2_G3_RECEIPTS NEW_NAME_ONLY')) { throw "Missing move-save independent restore" }
        if ($report -notmatch 'V8_RISK_RANDOM_HTTPS ID=R-074 GENERATION=3 BYTES=[0-9]+ SHA=[0-9A-F]{64}') { throw "Missing move-save fresh HTTPS" }
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-conflict') {
        foreach ($risk in @('068','069')) {
            foreach ($iteration in 0..2) {
                if ($mixedGui -notmatch "V8_RISK_RANDOM_NATIVE ID=R-$risk ITERATION=$iteration BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing handle native $risk $iteration" }
            }
            foreach ($generation in 1..3) {
                if ($report -notmatch "V8_RISK_RANDOM_RESTORED ID=R-$risk GENERATION=$generation BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing handle restore $risk $generation" }
            }
            if ($report -notmatch "V8_RISK_RANDOM_HTTPS ID=R-$risk GENERATION=3 BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing handle direct HTTPS $risk" }
        }
        foreach ($pair in @('068:1','069:1')) {
            $risk, $ordinals = $pair.Split(':')
            if ($report -notmatch "(?m)V8_RISK_RANDOM_CHANGED ID=R-$risk ORDINALS=$ordinals(?:&#xD;|\r)?$") { throw "Missing handle changed ordinal $risk" }
        }
        if ([regex]::Matches($mixedGui, 'V8_RISK_NATIVE_CONCURRENT_WINDOWS_CLOSE_FAILURE_SIGNAL').Count -ne 2) { throw "Missing both actual close-failure signals" }
        foreach ($risk in @('068','069')) {
            if ($mixedGui -notmatch "V8_RISK_NATIVE_CONCURRENT ID=R-$risk TWO_NATIVE_MOUNTS TWO_DIRTY_G1 WINNER_G2 LOSER_FLUSH_IO_ERROR FULL_SHA=[0-9A-F]{64} FRESH_PEER_REMOUNT") { throw "Missing native conflict $risk" }
            if (-not $report.Contains("V8_RISK_NATIVE_CONCURRENT_RESTORED ID=R-$risk EXACT_G1_G2_G3_RECEIPTS NO_LOSER_ADMISSION")) { throw "Missing restored conflict $risk" }
        }
    }
    if ($qaRef -eq 'refs/heads/test/v8-risk-native-noop-overflow' -or $qaRef -eq 'refs/heads/test/v8-risk-native-identical') {
        foreach ($risk in @('038','040')) {
            foreach ($iteration in 0..2) {
                if ($mixedGui -notmatch "V8_RISK_RANDOM_NATIVE ID=R-$risk ITERATION=$iteration BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing native $risk $iteration" }
            }
            $generations = @(1,2)
            foreach ($generation in $generations) {
                if ($report -notmatch "V8_RISK_RANDOM_RESTORED ID=R-$risk GENERATION=$generation BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing restore $risk $generation" }
            }
            if ($report -notmatch "V8_RISK_RANDOM_HTTPS ID=R-$risk GENERATION=[23] BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing direct HTTPS $risk" }
        }
        if (-not $report.Contains('V8_RISK_RANDOM_NOOP ID=R-040 GENERATION=2 NO_DELTA_ADMISSION')) { throw 'Missing overflow no-op proof' }
        if ($report -notmatch 'V8_RISK_SAME_BYTES_PHYSICAL_DELTA NEW_OBJECTS=0 NEW_CIPHERTEXT_BYTES=0 NO_DELTA_ADMISSION LIVE_KEYS_EXACT') { throw 'Missing equal-page measured physical delta' }
        if (-not $mixedGui.Contains('V8_RISK_NATIVE_OFFSET_OVERFLOW_REJECTED LENGTH_UNCHANGED')) { throw 'Missing native overflow rejection' }
    }
    if ($qaRef -eq 'refs/heads/test/v7-risk-native-boundaries') {
        foreach ($pair in @('R-306:409','R-307:400','R-308:400','R-309:400','R-317:409','R-318:404','R-316-zero:404','R-172:401')) {
            $risk, $code = $pair.Split(':')
            if (-not $report.Contains("V8_RISK_MALFORMED ID=$risk HTTP=$code EXACT_DB_UNCHANGED")) { throw "Missing malformed $risk" }
        }
        if ($report -notmatch 'V8_RISK_MALFORMED_LARGE_BODY HTTP=(400|413) DECLARED=16777216 SOURCE_READS=0') { throw 'Missing large body denial before source read' }
        if (-not $report.Contains('V8_RISK_MALFORMED_RESTORED_DB_AND_LIVE_OBJECT_KEYS_EXACT')) { throw 'Missing malformed independent restore' }
        foreach ($i in 1..8) {
            $risk = 'R-{0:D3}' -f $i
            foreach ($iteration in 0..1) {
                if ($mixedGui -notmatch "V7_RISK_NATIVE_SIZE ID=$risk BYTES=[0-9]+ SHA=[0-9A-F]{64} ITERATION=$iteration EOF") { throw "Missing V7 native $risk $iteration" }
            }
            if ($report -notmatch "V7_RISK_NATIVE_SIZE_HTTPS ID=$risk BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing V7 HTTPS $risk" }
            if ($report -notmatch "V7_RISK_NATIVE_SIZE_RESTORED ID=$risk BYTES=[0-9]+ SHA=[0-9A-F]{64}") { throw "Missing V7 restore $risk" }
        }
    }
    Write-Output 'QA_HOSTED_WINDOWS_NATIVE_MIXED_AND_STRICT_PG_DOKAN_PASS'
}
finally {
    try {
        if ($pgStarted) {
            Run-Native (Join-Path $pgbin 'pg_ctl.exe') @('stop','-D',$pgdata,'-m','fast','-w','-t','45')
        }
    } finally {
        if ($null -ne $weedProcess -and -not $weedProcess.HasExited) { Stop-Process -Id $weedProcess.Id -ErrorAction Stop }
        if (Test-Path -LiteralPath $pwfile) { Remove-Item -LiteralPath $pwfile }
        foreach ($key in @('AWS_ACCESS_KEY_ID','AWS_SECRET_ACCESS_KEY','PGPASSWORD')) {
            Remove-Item "Env:$key" -ErrorAction SilentlyContinue
        }
    }
}
