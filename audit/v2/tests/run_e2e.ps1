<#
End-to-end tests of the PACKAGED sender (dist\LANFileTransfer\LANFileTransfer.exe), driven through
Windows UI Automation (e2e_drive.ps1) against the real receive.py and a hostile TLS endpoint.

  powershell -ExecutionPolicy Bypass -File audit\v2\tests\run_e2e.ps1 -Exe dist\LANFileTransfer\LANFileTransfer.exe -Python .venv\Scripts\python.exe

Throwaway identities and payloads are created under %TEMP% and deleted afterwards. Nothing private is written
to the repository. The sender window appears on the desktop while each scenario runs.
Results are written to audit\v2\logs\e2e_results.json with temporary paths replaced by <TMP>.
#>
param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$Python,
    [string]$Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path,
    [string]$Out = (Join-Path $PSScriptRoot '..\logs\e2e_results.json')
)
$ErrorActionPreference = 'Stop'
$Exe = (Resolve-Path $Exe).Path; $Python = (Resolve-Path $Python).Path
$openssl = (Get-Command openssl -ErrorAction SilentlyContinue).Source
if (-not $openssl) { $openssl = 'C:\Program Files\Git\usr\bin\openssl.exe' }
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('lanfile-e2e-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory $tmp)

function Free-Port { $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0); $l.Start(); $p = $l.LocalEndpoint.Port; $l.Stop(); $p }
function Hide([string]$s) { if ($null -eq $s) { return $s }; $s.Replace($tmp, '<TMP>').Replace($tmp.Replace('\', '/'), '<TMP>') }
function Start-Rx($name, $port, $extra) {
    $args = @('-E', '-s', "`"$Repo\receive.py`"", '--bind', '127.0.0.1', '--port', $port, '--identity', "`"$tmp\recv`"",
              '--output', "`"$tmp\rx\$name`"") + $extra
    $p = Start-Process -FilePath $Python -ArgumentList $args -RedirectStandardOutput "$tmp\$name.out" `
        -RedirectStandardError "$tmp\$name.err" -PassThru -WindowStyle Hidden
    [void]$p.Handle
    for ($i = 0; $i -lt 60 -and -not (Select-String -Path "$tmp\$name.out" -Pattern 'Waiting on' -Quiet -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 250 }
    $p
}
function Drive($port, $file, $wait) {
    (& (Join-Path $PSScriptRoot 'e2e_drive.ps1') -Exe $Exe -Ip '127.0.0.1' -Port $port -Identity "$tmp\send" -File $file -WaitSeconds $wait) | Out-String | ConvertFrom-Json
}

$results = [ordered]@{}
try {
    # --- throwaway identities (private keys live only in %TEMP% and are deleted in finally)
    Set-Content -Path "$tmp\o.cnf" -Value "[req]`r`ndistinguished_name=dn`r`n[dn]" -Encoding ascii
    foreach ($r in @(@('recv', 'serverAuth'), @('send', 'clientAuth'), @('evil', 'serverAuth'))) {
        [void](New-Item -ItemType Directory "$tmp\$($r[0])")
        $a = "req -config `"$tmp\o.cnf`" -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj `"/CN=LAN $($r[0])`" " +
             "-addext `"basicConstraints=critical,CA:FALSE`" -addext `"extendedKeyUsage=$($r[1])`" -addext `"subjectAltName=IP:127.0.0.1`" " +
             "-keyout `"$tmp\$($r[0])\key.pem`" -out `"$tmp\$($r[0])\cert.pem`""
        $o = Start-Process -FilePath $openssl -ArgumentList $a -Wait -PassThru -NoNewWindow -RedirectStandardError "$tmp\openssl.err"
        if ($o.ExitCode -ne 0) { throw "openssl failed: $(Get-Content "$tmp\openssl.err" -Raw)" }
    }
    Copy-Item "$tmp\send\cert.pem" "$tmp\recv\peer.pem"; Copy-Item "$tmp\recv\cert.pem" "$tmp\send\peer.pem"; Copy-Item "$tmp\send\cert.pem" "$tmp\evil\peer.pem"
    [void](New-Item -ItemType Directory "$tmp\rx")
    & $Python -I -c "import os,sys; d=sys.argv[1]; open(d+r'\small.bin','wb').write(os.urandom(5_000_000)); f=open(d+r'\big.bin','wb'); b=os.urandom(1<<20); [f.write(b) for _ in range(400)]; f.close()" $tmp

    # --- A: 5 MB to the real receiver with --allow-from
    $port = Free-Port; $rx = Start-Rx 'small.out' $port @('--allow-from', '127.0.0.1')
    $d = Drive $port "$tmp\small.bin" 40
    if (-not $rx.WaitForExit(20000)) { Stop-Process -Id $rx.Id -Force }
    $zone = (Get-Content -LiteralPath "$tmp\rx\small.out" -Stream Zone.Identifier -ErrorAction SilentlyContinue) -join '|'
    $same = (Test-Path "$tmp\rx\small.out") -and ((Get-FileHash "$tmp\small.bin").Hash -eq (Get-FileHash "$tmp\rx\small.out").Hash)
    $results.A_positive_5MB = [ordered]@{
        pass = ($d.status -like 'Complete*' -and $same -and $zone -eq '[ZoneTransfer]|ZoneId=3' -and $rx.ExitCode -eq 0 -and $d.exit_code -eq 0)
        status = $d.status; progress = $d.progress; identical = $same; zone_identifier = $zone; receiver_exit = $rx.ExitCode
        exe_exit_on_close = $d.exit_code; receiver_stdout = Hide ([IO.File]::ReadAllText("$tmp\small.out.out")); log = Hide ([string]$d.log) }

    # --- B: hostile receiver presenting its own certificate with the correct IP SAN
    $port = Free-Port
    $atk = Start-Process -FilePath $Python -ArgumentList @('-I', "`"$PSScriptRoot\e2e_attacker.py`"", $port, "`"$tmp\evil\cert.pem`"", "`"$tmp\evil\key.pem`"") `
        -RedirectStandardOutput "$tmp\atk.out" -RedirectStandardError "$tmp\atk.err" -PassThru -WindowStyle Hidden
    for ($i = 0; $i -lt 60 -and -not (Select-String -Path "$tmp\atk.out" -Pattern 'READY' -Quiet -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 250 }
    $d = Drive $port "$tmp\small.bin" 20
    if (-not $atk.WaitForExit(15000)) { Stop-Process -Id $atk.Id -Force }
    $seen = [IO.File]::ReadAllText("$tmp\atk.out")
    $results.B_attacker_certificate = [ordered]@{
        pass = ($d.status -like 'Transfer failed (SSLCertVerificationError)*' -and $seen -match 'APP_BYTES 0')
        status = $d.status; progress = $d.progress; attacker_observed = $seen }

    # --- C: 400 MiB; sample the exe's TCP endpoints throughout
    $port = Free-Port; $rx = Start-Rx 'big.out' $port @('--max-mib', '512')
    $d = Drive $port "$tmp\big.bin" 120
    if (-not $rx.WaitForExit(30000)) { Stop-Process -Id $rx.Id -Force }
    $same = (Test-Path "$tmp\rx\big.out") -and ((Get-FileHash "$tmp\big.bin").Hash -eq (Get-FileHash "$tmp\rx\big.out").Hash)
    $remotes = @(($d.tcp_seen -split '; ') | Where-Object { $_ -match '->127\.0\.0\.1:(\d+) ' } | ForEach-Object { ($_ -split '->')[1].Split(' ')[0] } | Sort-Object -Unique)
    $results.C_400MiB_connection_audit = [ordered]@{
        pass = ($d.status -like 'Complete*' -and $same -and $d.tcp_before_send -eq 0 -and $remotes.Count -eq 1 -and $remotes[0] -eq "127.0.0.1:$port")
        status = $d.status; identical = $same; tcp_endpoints_before_send = $d.tcp_before_send; tcp_seen = $d.tcp_seen; receiver_port = $port }

    $results.rx_dir_after = @(Get-ChildItem -Force "$tmp\rx" | ForEach-Object Name)
} finally {
    $results.summary = "{0}/3 scenarios passed" -f @($results.Values | Where-Object { $_ -is [System.Collections.Specialized.OrderedDictionary] -and $_.pass }).Count
    $results | ConvertTo-Json -Depth 5 | Set-Content -Path $Out -Encoding utf8
    [IO.Directory]::Delete($tmp, $true)
}
Get-Content $Out
