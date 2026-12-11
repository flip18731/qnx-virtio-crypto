# Boots two QNX 8.0 x86_64 guests as two "ECUs" for the SecOC-style demo
# (scripts/demo-ecu.sh). Each guest has its own virtio-crypto device. A second
# NIC in each guest is linked to the other one through a QEMU "dgram" netdev
# (UDP on 127.0.0.1), which plays the bus. Both guests boot the same
# mkqnximage output with -snapshot, so the disk image is never written.
#   powershell -ExecutionPolicy Bypass -File scripts\start-ecu-pair.ps1 -Image C:\path\to\qemu-x86_64
# ECU A: ssh port 2222, bus address 10.77.0.1 (set by demo-ecu.sh)
# ECU B: ssh port 2224, bus address 10.77.0.2
# Linux: the same two qemu-system-x86_64 command lines as below, with -accel kvm if available,
# e.g. ECU A: ... -snapshot -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22 ...
#   -netdev dgram,id=bus0,local.type=inet,local.host=127.0.0.1,local.port=5555,remote.type=inet,remote.host=127.0.0.1,remote.port=5556
#   -device virtio-net-pci,netdev=bus0,mac=52:54:00:ec:00:0a   (ECU B: 2224, ports swapped, ...:0b)
# Serial logs: <image>\output\ecuA.out, ecuB.out. Stop: Stop-Process on the printed pids.
param([Parameter(Mandatory)] [string] $Image,
      [string] $Qemu = "C:\Program Files\qemu\qemu-system-x86_64.exe",
      [int] $SshA = 2222, [int] $SshB = 2224,
      [int] $BusA = 5555, [int] $BusB = 5556)
if (-not (Test-Path $Qemu)) { "QEMU not found: $Qemu (use -Qemu <path>)"; exit 1 }
if (-not (Test-Path "$Image\output\ifs.bin")) { "No mkqnximage output in $Image\output"; exit 1 }
foreach ($p in $SshA, $SshB) {
  if (Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue) {
    "Port $p is already in use (a QEMU guest already running?)"; exit 1 } }

function Get-EcuArgs($ssh, $local, $remote, $mac, $serial) {
  @('-accel','tcg','-cpu','max','-smp','2','-m','1G','-snapshot',
    '-kernel','output/ifs.bin','-drive','file=output/disk-qemu.vmdk,if=ide,id=drv0',
    '-netdev',"user,id=net0,hostfwd=tcp:127.0.0.1:$ssh-:22",'-device','virtio-net-pci,netdev=net0',
    '-netdev',"dgram,id=bus0,local.type=inet,local.host=127.0.0.1,local.port=$local,remote.type=inet,remote.host=127.0.0.1,remote.port=$remote",
    '-device',"virtio-net-pci,netdev=bus0,mac=$mac",
    '-object','rng-builtin,id=rng0','-device','virtio-rng-pci,rng=rng0',
    '-object','cryptodev-backend-builtin,id=cryp0','-device','virtio-crypto-pci,id=crypto0,cryptodev=cryp0',
    '-display','none','-chardev',"file,id=ser0,path=output/$serial",'-serial','chardev:ser0','-monitor','none')
}
Remove-Item "$Image\output\ecuA.out","$Image\output\ecuB.out" -ErrorAction SilentlyContinue
$a = Start-Process $Qemu -ArgumentList (Get-EcuArgs $SshA $BusA $BusB '52:54:00:ec:00:0a' 'ecuA.out') -WorkingDirectory $Image -WindowStyle Hidden -PassThru -ErrorAction Stop
$b = Start-Process $Qemu -ArgumentList (Get-EcuArgs $SshB $BusB $BusA '52:54:00:ec:00:0b' 'ecuB.out') -WorkingDirectory $Image -WindowStyle Hidden -PassThru -ErrorAction Stop
for ($i = 0; $i -lt 72; $i++) { Start-Sleep 5
  $ca = Get-Content "$Image\output\ecuA.out" -Raw -ErrorAction SilentlyContinue
  $cb = Get-Content "$Image\output\ecuB.out" -Raw -ErrorAction SilentlyContinue
  if ($a.HasExited -or $b.HasExited) { "QEMU exited (ECU A: $($a.HasExited), ECU B: $($b.HasExited))"; exit 1 }
  if ($ca -and $ca.Contains('Startup complete') -and $cb -and $cb.Contains('Startup complete')) {
    "Both ECUs booted after $(5*($i+1)) s (QEMU pids: ECU A $($a.Id), ECU B $($b.Id))"; exit 0 } }
"Timeout waiting for boot (QEMU pids: ECU A $($a.Id), ECU B $($b.Id))"
exit 1
