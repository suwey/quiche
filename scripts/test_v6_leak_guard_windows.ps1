# Manually verify the Windows IPv6 leak guard (see tun/platform/windows.rs).
#
# Checklist:
#   A. Baseline (no anywhere): the machine's real v6 egress works — proves
#      the environment can leak, so the guard's absence would be visible.
#   B. With anywhere running (v4-only config):
#      1. guard capture routes ::/1 + 8000::/1 point at the wintun adapter,
#      2. curl -6 must fail fast (ICMPv6 no-route from the handler) and
#         never expose the real v6 address,
#      3. nslookup must hit the DNS hijack (fake-ip), not the router's
#         RA-provided v6 DNS server,
#      4. curl -4 still goes through the proxy (split behavior unchanged),
#      5. runtime toggle: removing/adding the physical global v6 address
#         flips the guard within one 10 s poll cycle.
#
# Run in an elevated PowerShell on a machine with a global v6 address
# (verified dev machine: 192.168.50.75, WLAN "240e:..."):
#   powershell -ExecutionPolicy Bypass -File scripts/test_v6_leak_guard_windows.ps1

param([string]$Iface = "")

$ErrorActionPreference = "Continue"
if (-not $Iface) {
    $Iface = (Get-NetAdapter |
        Where-Object { $_.Status -eq "Up" -and $_.MediaType -eq "802.3" } |
        Select-Object -First 1).Name
    if (-not $Iface) { $Iface = "WLAN" }
}
Write-Host "=== 0. Interface: $Iface ==="

Write-Host ""
Write-Host "=== A. Baseline: real v6 egress (this is what would leak) ==="
ipconfig | Select-String "240e:|2[0-9a-f]{3}:" | Select-Object -First 4
$realV6 = (Get-NetIPAddress -AddressFamily IPv6 |
    Where-Object { $_.IPAddress -match '^2' -and $_.PrefixOrigin -ne 'WellKnown' } |
    Select-Object -First 1).IPAddress
if ($realV6) {
    Write-Host "Real global v6 present: $realV6"
    $out = & curl.exe -6 -s --max-time 10 https://api64.ipify.org 2>$null
    Write-Host "Direct v6 egress (no tunnel): $out"
    if ($out -eq $realV6) { Write-Host "=> egress uses the real address (leak surface exists)" }
} else {
    Write-Host "WARNING: no global v6 on this machine — leak-guard test environment incomplete"
}

Write-Host ""
Write-Host "=== B. With anywhere running (v4-only config) ==="

Write-Host ""
Write-Host "=== B1. Guard capture routes (::/1 + 8000::/1 on the wintun ifindex) ==="
$wintunIdx = (Get-NetAdapter -Name "wintun" -ErrorAction SilentlyContinue).ifIndex
if ($wintunIdx) {
    Get-NetRoute -AddressFamily IPv6 -DestinationPrefix "::/1","8000::/1" -ErrorAction SilentlyContinue |
        Format-Table DestinationPrefix, InterfaceIndex, RouteMetric -AutoSize
    Write-Host "wintun ifIndex: $wintunIdx — both routes must point at it"
} else {
    Write-Host "no wintun adapter visible (is anywhere running?)"
}

Write-Host ""
Write-Host "=== B2. Fail-fast + no leak: curl -6 must fail without exposing $realV6 ==="
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$out = & curl.exe -6 -s --max-time 10 https://api64.ipify.org 2>$null
$sw.Stop()
if ($out) {
    Write-Host "UNEXPECTED: v6 egress succeeded with '$out' after $($sw.ElapsedMilliseconds)ms"
    if ($out -eq $realV6) { Write-Host "=> REAL ADDRESS LEAKED" }
} else {
    Write-Host "v6 egress blocked as expected (failed after $($sw.ElapsedMilliseconds)ms — should be fast, not a timeout)"
}

Write-Host ""
Write-Host "=== B3. DNS must be hijacked (fake-ip), not the router's v6 DNS ==="
& nslookup www.taobao.com 2>&1 | Select-Object -First 8
Write-Host "(server must not be the router's global v6 address; answers must be 198.18.x fake-ips)"

Write-Host ""
Write-Host "=== B4. v4 split behavior unchanged: curl -4 goes through the proxy ==="
$out4 = & curl.exe -4 -s --max-time 15 https://api64.ipify.org 2>$null
Write-Host "v4 egress: $out4 (expect the proxy node's address)"

Write-Host ""
Write-Host "=== B5. Runtime toggle: drop the physical global v6, watch the guard (10s poll) ==="
Write-Host "Run manually:  netsh interface ipv6 delete address `"$Iface`" $realV6"
Write-Host "   ... wait ~15s, then:  Get-NetRoute -AddressFamily IPv6 -DestinationPrefix `"::/1`""
Write-Host "   (guard routes must disappear), then restore:"
Write-Host "  netsh interface ipv6 add address `"$Iface`" $realV6"
Write-Host "   ... and the guard routes must return within one poll cycle."
