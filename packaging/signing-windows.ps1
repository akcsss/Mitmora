$ErrorActionPreference = 'Stop'
if (!$env:MITMORA_SIGN_PFX) { return }
$pfx = Join-Path $env:RUNNER_TEMP 'mitmora-signing.pfx'
try {
  [IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($env:MITMORA_SIGN_PFX))
  $password = ConvertTo-SecureString $env:MITMORA_SIGN_PASSWORD -AsPlainText -Force
  $imported = Import-PfxCertificate -FilePath $pfx -Password $password -CertStoreLocation Cert:\CurrentUser\My
  $cert = @($imported | Where-Object HasPrivateKey)
  if ($cert.Count -ne 1) { throw 'The signing PFX must contain one private key' }
  $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
  $tool = Get-ChildItem -LiteralPath $kits -Directory | Sort-Object Name -Descending |
    ForEach-Object { Join-Path $_.FullName 'x64\signtool.exe' } |
    Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
  if (!$tool) { throw 'Windows SDK SignTool is required when signing is configured' }
  Add-Content -LiteralPath $env:GITHUB_ENV -Value "MITMORA_SIGN_THUMBPRINT=$($cert[0].Thumbprint)"
  Add-Content -LiteralPath $env:GITHUB_ENV -Value "MITMORA_SIGNTOOL=$tool"
} finally {
  if (Test-Path -LiteralPath $pfx) { Remove-Item -LiteralPath $pfx -Force }
}
