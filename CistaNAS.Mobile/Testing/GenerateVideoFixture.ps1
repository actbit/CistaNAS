# Generate test media through stdout; only authenticated ciphertext is written.
param([string]$Ffmpeg = 'ffmpeg')
$ErrorActionPreference = 'Stop'
$process = New-Object System.Diagnostics.Process
$process.StartInfo.FileName = $Ffmpeg
$process.StartInfo.Arguments = '-v error -f lavfi -i testsrc=size=64x64:rate=10 -t 2 -c:v libx264 -pix_fmt yuv420p -g 5 -movflags frag_keyframe -f mp4 pipe:1'
$process.StartInfo.UseShellExecute = $false
$process.StartInfo.CreateNoWindow = $true
$process.StartInfo.RedirectStandardOutput = $true
$process.Start() | Out-Null
$memory = New-Object System.IO.MemoryStream
$process.StandardOutput.BaseStream.CopyTo($memory)
$process.WaitForExit()
if ($process.ExitCode -ne 0) { throw 'ffmpeg failed' }
$plain = $memory.ToArray()
$nonce = [System.Security.Cryptography.RandomNumberGenerator]::GetBytes(12)
$cipher = [byte[]]::new($plain.Length)
$tag = [byte[]]::new(16)
$aes = [System.Security.Cryptography.AesGcm]::new([byte[]]::new(32), 16)
try { $aes.Encrypt($nonce, $plain, $cipher, $tag) }
finally { [System.Security.Cryptography.CryptographicOperations]::ZeroMemory($plain); $aes.Dispose(); $memory.Dispose(); $process.Dispose() }
$target = Join-Path $PSScriptRoot '../../CistaNAS.Tests/TestResults/viewer-video.enc'
[System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($target)) | Out-Null
[System.IO.File]::WriteAllBytes($target, [byte[]]($nonce + $tag + $cipher))
Write-Output "Encrypted video fixture: $target"

# Self-contained H.264 fixture for the V8 strict preflight (no audio track).
# This is generated test-only video, never user media. The temporary clear
# encoding stays inside the disposable test workspace and is removed.
$strict = Join-Path ([System.IO.Path]::GetTempPath()) ("cistanas-v8-smoke-" + [Guid]::NewGuid().ToString("N") + ".mp4")
try {
    & $Ffmpeg -v error -f lavfi -i 'testsrc2=size=160x90:rate=12' -t 12 -an -map_metadata -1 -fflags '+bitexact' -flags:v '+bitexact' -c:v libx264 -pix_fmt yuv420p -g 12 -movflags '+faststart' $strict
    if ($LASTEXITCODE -ne 0) { throw 'strict V8 test video generation failed' }
    $plain = [System.IO.File]::ReadAllBytes($strict)
    $nonce = [System.Security.Cryptography.RandomNumberGenerator]::GetBytes(12)
    $cipher = [byte[]]::new($plain.Length)
    $tag = [byte[]]::new(16)
    $aes = [System.Security.Cryptography.AesGcm]::new([byte[]]::new(32), 16)
    try { $aes.Encrypt($nonce, $plain, $cipher, $tag) }
    finally { [System.Security.Cryptography.CryptographicOperations]::ZeroMemory($plain); $aes.Dispose() }
    $target = Join-Path $PSScriptRoot '../../CistaNAS.Tests/TestResults/viewer-v8-video.enc'
    [System.IO.File]::WriteAllBytes($target, [byte[]]($nonce + $tag + $cipher))
    Write-Output "Encrypted strict V8 video fixture: $target"
}
finally { if (Test-Path -LiteralPath $strict) { Remove-Item -LiteralPath $strict -Force } }
