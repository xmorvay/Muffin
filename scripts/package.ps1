# Package the exact test build validated inside the isolated VM.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$version = [regex]::Match((Get-Content -Raw -LiteralPath "$root\Cargo.toml"), '(?m)^version = "(\d+\.\d+\.\d+)"').Groups[1].Value
if (!$version) {throw 'Missing workspace version'}
$source = "$root\target\test-signed"
$name = "Muffin-v$version-windows-x64.zip"
$out = "$root\dist\v$version"
$files = @('muffin.sys','muffin.inf','muffin.cat','muffin.exe','muffin-service.exe')
$stage = Join-Path $root ("target\archive-" + [guid]::NewGuid().ToString('N'))
New-Item -Type Directory -Path $stage | Out-Null
New-Item -Type Directory -Path $out -Force | Out-Null
function Get-ChecksumLine([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + [IO.Path]::GetFileName($Path)
}
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new("$source\test.cer")
if ($cert.Subject -ne 'CN=Muffin Lab Only' -or $cert.NotAfter -le (Get-Date)) {throw 'Expected an unexpired test certificate'}
$manifest = foreach ($file in $files) {
    $path = Join-Path $source $file
    if ((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw "Unexpected link $file"}
    if ($file -ne 'muffin.inf') {
        $sig = Get-AuthenticodeSignature -LiteralPath $path
        if ($sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint -or $sig.Status -notin 'Valid','UnknownError','NotTrusted') {throw "Unexpected signature on $file"}
    }
    Copy-Item -LiteralPath $path -Destination $stage
    Get-ChecksumLine "$stage\$file"
}
$manifest | Set-Content -LiteralPath "$stage\SHA256SUMS.txt" -Encoding ascii
$members = $files + 'SHA256SUMS.txt'
$archive = "$out\$name"
tar.exe -a -cf $archive -C $stage @members
if ($LASTEXITCODE) {throw 'Archive failed'}
$contents = @(tar.exe -tf $archive)
if ($LASTEXITCODE -or (Compare-Object $members $contents)) {throw 'Unexpected archive contents'}
Copy-Item -LiteralPath "$stage\muffin.sys" -Destination "$out\muffin.sys" -Force
Get-ChecksumLine $archive | Set-Content -LiteralPath "$out\SHA256SUMS.txt" -Encoding ascii
Get-ChecksumLine $archive
