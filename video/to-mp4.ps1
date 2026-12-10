# Converts the rendered WebM (VP9) into an H.264 MP4 with Windows' built-in Media Foundation
# transcoder - no extra software. Needs the VP9 Video Extensions (preinstalled on Windows 11).
#   powershell -ExecutionPolicy Bypass -File video\to-mp4.ps1 [-In video\out\vcrypto-demo.webm] [-Out video\out\vcrypto-demo.mp4]
param(
  [string]$In  = "$PSScriptRoot\out\vcrypto-demo.webm",
  [string]$Out = "$PSScriptRoot\out\vcrypto-demo.mp4"
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
  $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
$asTaskProg = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
  $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncActionWithProgress`1' })[0]
function Await($op, [Type]$t) { $task = $asTask.MakeGenericMethod($t).Invoke($null, @($op)); $task.Wait(-1) | Out-Null; $task.Result }

[void][Windows.Storage.StorageFile, Windows.Storage, ContentType = WindowsRuntime]
[void][Windows.Media.Transcoding.MediaTranscoder, Windows.Media.Transcoding, ContentType = WindowsRuntime]
[void][Windows.Media.MediaProperties.MediaEncodingProfile, Windows.Media.MediaProperties, ContentType = WindowsRuntime]

$inPath = (Resolve-Path $In).Path
if (Test-Path $Out) { Remove-Item $Out }
New-Item -ItemType File -Path $Out | Out-Null
$outPath = (Resolve-Path $Out).Path

$src = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($inPath)) ([Windows.Storage.StorageFile])
$dst = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($outPath)) ([Windows.Storage.StorageFile])

$profile = [Windows.Media.MediaProperties.MediaEncodingProfile]::CreateMp4([Windows.Media.MediaProperties.VideoEncodingQuality]::HD1080p)
$profile.Video.Bitrate = 12000000
$profile.Video.FrameRate.Numerator = 30; $profile.Video.FrameRate.Denominator = 1
$profile.Audio = $null

$tc = New-Object Windows.Media.Transcoding.MediaTranscoder
$tc.HardwareAccelerationEnabled = $true
$prep = Await ($tc.PrepareFileTranscodeAsync($src, $dst, $profile)) ([Windows.Media.Transcoding.PrepareTranscodeResult])
if (-not $prep.CanTranscode) { throw "cannot transcode: $($prep.FailureReason)" }
$op = $prep.TranscodeAsync()
$task = $asTaskProg.MakeGenericMethod([double]).Invoke($null, @($op))
$task.Wait(-1) | Out-Null
if ($task.IsFaulted) { throw $task.Exception }
"wrote $Out ($([math]::Round((Get-Item $Out).Length / 1MB, 1)) MB)"
