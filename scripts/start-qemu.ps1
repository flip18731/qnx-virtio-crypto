# Windows variant of start-qemu.sh. Boots a QNX 8.0 x86_64 mkqnximage image
# headless with a virtio-crypto device; serial log -> <image>\output\qemu.out
#   powershell -ExecutionPolicy Bypass -File scripts\start-qemu.ps1 -Image C:\path\to\qemu-x86_64
#   ... -Accel whpx      use Windows Hypervisor Platform instead of TCG emulation (x64 hosts)
param([Parameter(Mandatory)] [string] $Image,
      [string] $Qemu = "C:\Program Files\qemu\qemu-system-x86_64.exe",
      [int] $SshPort = 2222,
      [string] $Accel = "tcg")
if (-not (Test-Path $Qemu)) { "QEMU not found: $Qemu (use -Qemu <path>)"; exit 1 }
if (-not (Test-Path "$Image\output\ifs.bin")) { "No mkqnximage output in $Image\output"; exit 1 }
# something already listens on the ssh port: assume it is our VM
if (Get-NetTCPConnection -LocalPort $SshPort -State Listen -ErrorAction SilentlyContinue) {
  "Port $SshPort is already in use (QEMU already running?)"; exit 0 }
$a = @('-accel',$Accel,'-cpu','max','-smp','2','-m','1G',
  '-kernel','output/ifs.bin','-drive','file=output/disk-qemu.vmdk,if=ide,id=drv0',
  '-netdev',"user,id=net0,hostfwd=tcp:127.0.0.1:$SshPort-:22",'-device','virtio-net-pci,netdev=net0',
  '-object','rng-builtin,id=rng0','-device','virtio-rng-pci,rng=rng0',
  '-object','cryptodev-backend-builtin,id=cryp0','-device','virtio-crypto-pci,id=crypto0,cryptodev=cryp0',
  '-display','none','-chardev','file,id=ser0,path=output/qemu.out','-serial','chardev:ser0','-monitor','none')
$p = Start-Process $Qemu -ArgumentList $a -WorkingDirectory $Image -WindowStyle Hidden -PassThru -ErrorAction Stop
for ($i = 0; $i -lt 60; $i++) { Start-Sleep 5
  $c = Get-Content "$Image\output\qemu.out" -Raw -ErrorAction SilentlyContinue
  if ($c -and $c.Contains('Startup complete')) { "QNX booted after $(5*($i+1)) s (QEMU pid $($p.Id))"; exit 0 }
  if ($p.HasExited) { "QEMU exited with $($p.ExitCode)"; exit 1 } }
"Timeout waiting for boot (QEMU pid $($p.Id) still running)"
exit 1
