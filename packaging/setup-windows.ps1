$ErrorActionPreference = 'Stop'
$env:DOTNET_ROLL_FORWARD = 'Major'
Add-Content -LiteralPath $env:GITHUB_ENV -Value "DOTNET_ROLL_FORWARD=$env:DOTNET_ROLL_FORWARD"
$archive = Join-Path $env:RUNNER_TEMP 'nsis-3.11.zip'
$directory = Join-Path $env:RUNNER_TEMP 'mitmora-nsis'
# SourceForge answers PowerShell's user agent with an HTML page; curl gets the file.
curl.exe --fail --location --silent --show-error --retry 3 --output $archive 'https://downloads.sourceforge.net/project/nsis/NSIS%203/3.11/nsis-3.11.zip'
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$hash = (Get-FileHash -LiteralPath $archive).Hash
if ($hash -ne 'C7D27F780DDB6CFFB4730138CD1591E841F4B7EDB155856901CDF5F214394FA1') {
  throw "NSIS archive checksum mismatch: $hash, $((Get-Item -LiteralPath $archive).Length) bytes"
}
Expand-Archive -LiteralPath $archive -DestinationPath $directory
Add-Content -LiteralPath $env:GITHUB_PATH -Value (Join-Path $directory 'nsis-3.11')
$wix = Join-Path $env:RUNNER_TEMP 'mitmora-wix'
dotnet tool install wix --version 4.0.6 --tool-path $wix
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
foreach ($extension in 'WixToolset.UI.wixext/4.0.6', 'WixToolset.Util.wixext/4.0.6') {
  & (Join-Path $wix 'wix') extension add -g $extension
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
Add-Content -LiteralPath $env:GITHUB_PATH -Value $wix
