# AArch64 variant of start-qemu.ps1. Boots the QNX 8.0 aarch64le image built by
# scripts/mkimage-aarch64.sh on the QEMU "virt" machine, headless, with a virtio-crypto
# device on the virtio-mmio transport (devc-vcrypto -M qemu-virt). See docs/AARCH64.md.
# The serial console is a TCP socket (default 127.0.0.1:4555, used by scripts/demo-aarch64.sh)
# and is also logged to <image>\output\qemu.out.
#   powershell -ExecutionPolicy Bypass -File scripts\start-qemu-aarch64.ps1 -Image C:\path\to\qemu-aarch64
param([Parameter(Mandatory)] [string] $Image,
      [string] $Qemu = "C:\Program Files\qemu\qemu-system-aarch64.exe",
      [int] $SerialPort = 4555,
      [string] $Cpu = "cortex-a57",
      [string] $Memory = "1G")
if (-not (Test-Path $Qemu)) { "QEMU not found: $Qemu (use -Qemu <path>)"; exit 1 }
if (-not (Test-Path "$Image\output\ifs.bin")) { "No mkqnximage output in $Image\output"; exit 1 }
if (Get-NetTCPConnection -LocalPort $SerialPort -State Listen -ErrorAction SilentlyContinue) {
  "Port $SerialPort is already in use (QEMU already running?)"; exit 0 }
Remove-Item "$Image\output\qemu.out" -ErrorAction SilentlyContinue
$a = @('-machine','virt','-cpu',$Cpu,'-smp','2','-m',$Memory,'-kernel','output/ifs.bin',
  # modern (virtio 1.x) register layout on every virtio-mmio transport
  '-global','virtio-mmio.force-legacy=false',
  '-object','cryptodev-backend-builtin,id=cryp0','-device','virtio-crypto-device,cryptodev=cryp0',
  '-display','none','-monitor','none',
  '-chardev',"socket,id=ser0,host=127.0.0.1,port=$SerialPort,server=on,wait=off,logfile=output/qemu.out",
  '-serial','chardev:ser0')
$p = Start-Process $Qemu -ArgumentList $a -WorkingDirectory $Image -WindowStyle Hidden -PassThru -ErrorAction Stop
for ($i = 0; $i -lt 60; $i++) { Start-Sleep 5
  $c = Get-Content "$Image\output\qemu.out" -Raw -ErrorAction SilentlyContinue
  if ($c -and $c.Contains('Startup complete')) { "QNX booted after $(5*($i+1)) s (QEMU pid $($p.Id), serial console 127.0.0.1:$SerialPort)"; exit 0 }
  if ($p.HasExited) { "QEMU exited with $($p.ExitCode)"; exit 1 } }
"Timeout waiting for boot (QEMU pid $($p.Id) still running)"
exit 1
