# rxray Windows TUN/WFP 真机冒烟：启动 -> 断言系统配置与 WFP -> 退出 -> 断言清理。
# 需要管理员权限、rxray.exe、wintun.dll 和一份带 tun 入站的配置。
param(
    [Parameter(Mandatory = $true)][string]$Config,
    [string]$Rxray = (Join-Path $PSScriptRoot '..\target\debug\rxray.exe'),
    [string]$WintunDir = (Join-Path $PSScriptRoot '..\target\debug'),
    [string]$InterfaceName = 'rxray_tun0',
    [string]$AllowedProbe = '',
    [string]$BlockedProbe = '',
    [int]$StartTimeoutSec = 30
)

$ErrorActionPreference = 'Stop'
function Fail($m) { Write-Host "FAIL: $m" -ForegroundColor Red; exit 1 }
function Ok($m) { Write-Host "PASS: $m" -ForegroundColor Green }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Fail '需要管理员权限' }
if (-not (Test-Path $Rxray)) { Fail "找不到 rxray.exe: $Rxray" }
if (-not (Test-Path (Join-Path $WintunDir 'wintun.dll'))) { Fail "找不到 wintun.dll: $WintunDir" }

$env:PATH = "$WintunDir;$env:PATH"
$before = @{
    Addr = @(Get-NetIPAddress -InterfaceAlias $InterfaceName -ErrorAction SilentlyContinue | Select-Object -ExpandProperty IPAddress)
    Route = @(Get-NetRoute -InterfaceAlias $InterfaceName -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DestinationPrefix)
}
$proc = Start-Process -FilePath $Rxray -ArgumentList @('-c', $Config) -PassThru -NoNewWindow
try {
    $deadline = (Get-Date).AddSeconds($StartTimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if ($proc.HasExited) { Fail "rxray 提前退出，code=$($proc.ExitCode)" }
        $iface = Get-NetAdapter -Name $InterfaceName -ErrorAction SilentlyContinue
        if ($iface -and $iface.Status -eq 'Up') { break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $iface -or $iface.Status -ne 'Up') { Fail "适配器 $InterfaceName 未在 $StartTimeoutSec 秒内 Up" }
    Ok "适配器 Up，LUID=$((Get-NetAdapter -Name $InterfaceName).Luid)"

    $mtu = (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4).NlMtu
    if (-not $mtu) { Fail 'IPv4 MTU 未设置' }
    Ok "MTU=$mtu"

    $addr = @(Get-NetIPAddress -InterfaceAlias $InterfaceName -ErrorAction SilentlyContinue)
    if ($addr.Count -le $before.Addr.Count) { Fail '没有新增 gateway 地址' }
    Ok "地址数=$($addr.Count)"

    $routes = @(Get-NetRoute -InterfaceAlias $InterfaceName -ErrorAction SilentlyContinue)
    if ($routes.Count -le $before.Route.Count) { Fail '没有新增路由' }
    Ok "路由数=$($routes.Count)"

    $dns = @(Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
    if ($dns.Count -eq 0) { Fail '没有设置 DNS' }
    Ok "DNS=$($dns -join ',')"

    $reg = (Get-DnsClient -InterfaceAlias $InterfaceName -ErrorAction SilentlyContinue).RegisterThisConnectionsAddress
    if ($reg -ne $false) { Fail "动态 DNS 注册未关闭: $reg" }
    Ok '动态 DNS 注册已关闭'

    $ipif = Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if ($null -eq $ipif) { Fail '取不到 IPv4 接口参数' }
    Ok "IPv4 metric=$($ipif.InterfaceMetric) autoMetric=$($ipif.AutomaticMetric) routerDiscovery=$($ipif.RouterDiscovery) dad=$($ipif.DadTransmits)"

    $xml = Join-Path $env:TEMP 'rxray-wfp.xml'
    netsh wfp show filters file=$xml | Out-Null
    [xml]$doc = Get-Content $xml
    $sub = $doc.DocumentElement.subLayers.subLayer | Where-Object { $_.displayData.name -eq 'rxray TUN' }
    if (-not $sub) { Fail 'WFP 中没有 rxray TUN 子层' }
    $count = @($doc.DocumentElement.filters.filter | Where-Object { $_.subLayerKey -eq $sub.subLayerKey }).Count
    if ($count -eq 0) { Fail 'WFP 子层没有 filter' }
    Ok "WFP filter=$count"
    Remove-Item $xml -ErrorAction SilentlyContinue

    if ($BlockedProbe) {
        if (Test-NetConnection -ComputerName $BlockedProbe -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue) {
            Fail "BlockedProbe $BlockedProbe 仍可连通，WFP 泄漏拦截未生效"
        }
        Ok "BlockedProbe $BlockedProbe 被拦截"
    }
    if ($AllowedProbe) {
        if (-not (Test-NetConnection -ComputerName $AllowedProbe -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
            Fail "AllowedProbe $AllowedProbe 不可达，TUN 路由或数据面有问题"
        }
        Ok "AllowedProbe $AllowedProbe 可达"
    }
}
finally {
    if ($proc -and -not $proc.HasExited) {
        $proc.CloseMainWindow() | Out-Null
        if (-not $proc.WaitForExit(5000)) { $proc.Kill(); $proc.WaitForExit() }
    }
    Start-Sleep -Seconds 2
    $leftIface = Get-NetAdapter -Name $InterfaceName -ErrorAction SilentlyContinue
    $leftAddr = @(Get-NetIPAddress -InterfaceAlias $InterfaceName -ErrorAction SilentlyContinue)
    $leftRoute = @(Get-NetRoute -InterfaceAlias $InterfaceName -ErrorAction SilentlyContinue)
    $leftDns = @(Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -ErrorAction SilentlyContinue)
    if ($leftIface) { Write-Host 'WARN: 适配器仍存在' -ForegroundColor Yellow }
    if ($leftAddr.Count -gt 0) { Write-Host "WARN: 地址残留 $($leftAddr.Count)" -ForegroundColor Yellow }
    if ($leftRoute.Count -gt 0) { Write-Host "WARN: 路由残留 $($leftRoute.Count)" -ForegroundColor Yellow }
    if ($leftDns.Count -gt 0) { Write-Host "WARN: DNS 残留" -ForegroundColor Yellow }
}
Ok 'Windows TUN/WFP 冒烟完成'
