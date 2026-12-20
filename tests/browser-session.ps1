[CmdletBinding()]
param(
    [ValidateSet('Chrome','Edge','Brave','Vivaldi','Opera','OperaGX','Firefox')]
    [string[]] $Include = @('Chrome','Edge','Brave','Vivaldi','Opera','OperaGX','Firefox')
)
$ErrorActionPreference = 'Stop'
$system = Get-CimInstance Win32_ComputerSystem
if ($system.Manufacturer -ne 'Microsoft Corporation' -or $system.Model -ne 'Virtual Machine' -or
    $env:MUFFIN_GUEST -ne 'isolated-hyper-v' -or $env:USERPROFILE -ne 'C:\Users\MuffinQA' -or
    (Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True')) {
    throw 'Run as the disposable MuffinQA user in an offline Hyper-V guest'
}
$who = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($who.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Expected a standard user' }
if (Get-Process chrome,msedge,brave,opera,vivaldi,firefox -ErrorAction SilentlyContinue) {
    throw 'Start with all test browsers closed'
}
$run = [guid]::NewGuid().ToString('N')
$proof = Join-Path $env:USERPROFILE "Muffin-$run"
New-Item -Path $proof -ItemType Directory | Out-Null

$cases=@(
@("Chrome","C:\Program Files\Google\Chrome\Application\chrome.exe","$env:LOCALAPPDATA\Google\Chrome\User Data"),
@("Edge","C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe","$env:LOCALAPPDATA\Microsoft\Edge\User Data"),
@("Brave","C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe","$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"),
@("Vivaldi","C:\Program Files\Vivaldi\Application\vivaldi.exe","$env:LOCALAPPDATA\Vivaldi\User Data"),
@("Opera","C:\Program Files\Opera\opera.exe","$env:APPDATA\Opera Software\Opera Stable"),
@("OperaGX","C:\Program Files\Opera GX\opera.exe","$env:APPDATA\Opera Software\Opera GX Stable"),
@("Firefox","C:\Program Files\Mozilla Firefox\firefox.exe","$env:APPDATA\Mozilla\Firefox\Profiles\muffin.default")
)

function Invoke-CookiePage([string]$Name, [string]$Exe, [string]$Profile, [string]$Mode, [string]$Marker) {
    $server = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $server.Start()
    try {
        $port = $server.LocalEndpoint.Port
        $url = "http://127.0.0.1:$port/$Mode"
        $file = "$proof\$Name-$Mode.png"
        $arguments = '--headless=new --no-first-run --no-default-browser-check --disable-background-networking --disable-gpu --window-size=960,540 --timeout=4500 --user-data-dir="'+$Profile+'" --screenshot="'+$file+'" '+$url
        if ($Name -eq 'Firefox') {
            $arguments = '-headless -no-remote -profile "'+$Profile+'" --window-size 960,540 --screenshot "'+$file+'" '+$url
        }
        $launch = [Diagnostics.ProcessStartInfo]::new($Exe,$arguments)
        $launch.UseShellExecute = $false
        $launch.CreateNoWindow = $true
        $launch.WorkingDirectory = $proof
        $process = [Diagnostics.Process]::Start($launch)
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $returned = $false
        $redirected = $false
        $cr = [Environment]::NewLine
        while ($watch.Elapsed.TotalSeconds -lt 25) {
            if (!$server.Pending()) {
                if ($process.HasExited -and $watch.Elapsed.TotalSeconds -gt 4) { break }
                Start-Sleep -Milliseconds 40
                continue
            }
            $client = $server.AcceptTcpClient()
            try {
                $stream = $client.GetStream()
                $stream.ReadTimeout = 1500
                $reader = [IO.StreamReader]::new($stream)
                $request = $reader.ReadLine()
                $found = $false
                while ($line = $reader.ReadLine()) {
                    if ($line -match ("^Cookie:.*\bmuffin_demo=" + $Marker + '(?:;|$)')) { $found = $true }
                }
                $status = '404 Not Found'
                $header = ''
                $body = ''
                if ($Mode -eq 'seed' -and $request -match '^GET /seed ') {
                    $redirected = $true
                    $status = '302 Found'
                    $header = "Set-Cookie: muffin_demo=$Marker; Max-Age=3600; Path=/; HttpOnly; SameSite=Lax" + $cr + 'Location: /check' + $cr
                } elseif (($redirected -and $request -match '^GET /check ') -or
                    ($Mode -eq 'resume' -and $request -match '^GET /resume ')) {
                    $status = '200 OK'
                    $returned = $found
                    $result = if ($found) { 'Test cookie returned' } else { 'Test cookie missing' }
                    $body = "<!doctype html><title>Muffin QA</title><style>body{background:#0c0e10;color:#fff;margin:90px;font:24px Consolas}h1{color:#7E9C7C}</style><h1>$Name &middot; $Mode</h1>$result"
                }
                $bytes = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 $status" + $cr + $header + 'Content-Type: text/html' + $cr + "Content-Length: $($body.Length)" + $cr + 'Connection: close' + $cr + $cr + $body)
                $stream.Write($bytes,0,$bytes.Length)
                if ($status -eq '200 OK') { break }
            } catch [IO.IOException] {
                # A speculative loopback connection may close without a request.
            } finally {
                $client.Dispose()
            }
        }
        $server.Stop()
        $exited = $process.WaitForExit(12000)
        $exitOk = $exited -and $process.ExitCode -eq 0
        $shot = Test-Path -LiteralPath $file
        Write-Output "$Name $Mode cookie=$returned cleanExit=$exitOk screenshot=$shot"
        if (!$exitOk -or !$returned) { throw "$Name $Mode did not complete normally" }
    } finally {
        $server.Stop()
        if ($process) { $process.Dispose() }
    }
}

$failures = 0
foreach ($case in $cases) {
    $name,$exe,$profile = $case
    if ($name -notin $Include) { continue }
    if (!(Test-Path -LiteralPath $exe)) { throw "Missing test browser $name" }
    # A standard account cannot enumerate Filter Manager instances. Validate
    # the ABI v2 service report and the exact installation bit instead.
    $report = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Muffin' -Name Status).Status
    $index = [array]::IndexOf(@('Chrome','Edge','Brave','Vivaldi','Opera','OperaGX','Firefox'),$name)
    if ($exe.StartsWith('C:\Program Files (x86)\')) { $index += 7 }
    $age = ([long][Environment]::TickCount - [long][BitConverter]::ToUInt64($report,96)) -band 4294967295L
    if ($report.Length -ne 112 -or [BitConverter]::ToUInt64($report,0) -ne 2 -or $age -gt 4000 -or
        [BitConverter]::ToUInt64($report,104) -ne (Get-Process muffin-service).Id -or
        !([BitConverter]::ToUInt16($report,80) -band (1 -shl $index))) {
        throw "Missing or stale policy for $name"
    }
    New-Item -ItemType Directory -Path $profile -Force | Out-Null
    $marker = [guid]::NewGuid().ToString('N')
    try {
        Invoke-CookiePage $name $exe $profile seed $marker
        Invoke-CookiePage $name $exe $profile resume $marker
    } catch {
        $failures++
        Write-Output $_.Exception.Message
    }
}
if ($failures) { throw "$failures browser checks failed" }
