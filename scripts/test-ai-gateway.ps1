<#
.SYNOPSIS
  Live verification for josh-ai-gateway:
  1) Calls dynamic/non-clinical-default twice with a fresh non-clinical prompt -> expects MISS then HIT.
  2) Calls dynamic/non-clinical-fallback-probe (cache bypassed) -> expects fallback to @cf/ibm-granite/granite-4.0-h-micro.
  Zero secrets printed. Strictly non-clinical synthetic prompts only.
#>
[CmdletBinding()]
param(
  [string]$AccountId = "3595a7fd319d3f70688957006273406a",
  [string]$GatewayId = "josh-ai-gateway"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Read-CredManOptional {
  param([string]$TargetName)
  if (-not ("J.AigCred" -as [type])) {
    Add-Type -Namespace J -Name AigCred -MemberDefinition @'
[DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool CredRead(string target, int type, int flags, out IntPtr cred);
[DllImport("advapi32.dll")] public static extern void CredFree(IntPtr cred);
[StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] public struct CREDENTIAL { public int Flags; public int Type; public string TargetName; public string Comment; public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten; public int CredentialBlobSize; public IntPtr CredentialBlob; public int Persist; public int AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName; }
'@
  }
  $ptr = [IntPtr]::Zero
  if ([J.AigCred]::CredRead($TargetName, 1, 0, [ref]$ptr)) {
    try {
      $cred = [Runtime.InteropServices.Marshal]::PtrToStructure($ptr, [type][J.AigCred+CREDENTIAL])
      if ($cred.CredentialBlobSize -gt 0) {
        $bytes = New-Object byte[] $cred.CredentialBlobSize
        [Runtime.InteropServices.Marshal]::Copy($cred.CredentialBlob, $bytes, 0, $bytes.Length)
        $isUtf16 = ($bytes.Length -ge 2 -and ($bytes.Length % 2) -eq 0 -and $bytes[1] -eq 0)
        $val = if ($isUtf16) { [Text.Encoding]::Unicode.GetString($bytes) } else { [Text.Encoding]::UTF8.GetString($bytes) }
        [Array]::Clear($bytes, 0, $bytes.Length)
        $trimmed = $val.Trim()
        if ($trimmed) { return $trimmed }
      }
    } finally {
      [J.AigCred]::CredFree($ptr)
    }
  }
  return $null
}

function Resolve-GatewayAuthToken {
  if ($env:CF_AIG_TOKEN -and $env:CF_AIG_TOKEN.Trim()) {
    return $env:CF_AIG_TOKEN.Trim()
  }
  $cred = Read-CredManOptional -TargetName "HermesSecrets/CF_AI_GATEWAY_TOKEN"
  if ($cred) {
    return $cred
  }
  $cfConfig = Join-Path $env:APPDATA "xdg.config\cloudflare\config\default.json"
  if (Test-Path $cfConfig) {
    $parsed = Get-Content -Raw -Path $cfConfig | ConvertFrom-Json
    if ($parsed.oauth_token) {
      return [string]$parsed.oauth_token
    }
  }
  throw "No AI Gateway auth token found (checked CF_AIG_TOKEN, HermesSecrets/CF_AI_GATEWAY_TOKEN, and cf default.json)."
}

function Invoke-GatewayChat {
  param(
    [string]$Endpoint,
    [string]$Token,
    [string]$Model,
    [string]$Prompt,
    [switch]$SkipCache
  )

  $headers = @{
    "Content-Type"         = "application/json"
    "User-Agent"           = "josh-ai-gateway-test/1.0"
    "cf-aig-authorization" = "Bearer $Token"
    "Authorization"        = "Bearer $Token"
  }
  if ($SkipCache) {
    $headers["cf-aig-skip-cache"] = "true"
  }

  $payload = @{
    model       = $Model
    messages    = @(@{ role = "user"; content = $Prompt })
    max_tokens  = 16
    temperature = 0
  } | ConvertTo-Json -Depth 5 -Compress

  $resp = Invoke-WebRequest -Method POST -Uri $Endpoint -Headers $headers -Body $payload -TimeoutSec 30 -UseBasicParsing
  $cacheStatus = $resp.Headers["cf-aig-cache-status"]
  if ($cacheStatus -is [array]) { $cacheStatus = $cacheStatus[0] }
  $json = $resp.Content | ConvertFrom-Json
  return [pscustomobject]@{
    StatusCode  = [int]$resp.StatusCode
    CacheStatus = [string]$cacheStatus
    Model       = [string]$json.model
    Reply       = [string]$json.choices[0].message.content
  }
}

$token = Resolve-GatewayAuthToken
$endpoint = "https://gateway.ai.cloudflare.com/v1/$AccountId/$GatewayId/compat/chat/completions"
$nonce = [guid]::NewGuid().ToString("N").Substring(0, 8)
$cachePrompt = "Non-clinical AI Gateway cache verification ($nonce). Reply with OK only."

$run1 = Invoke-GatewayChat -Endpoint $endpoint -Token $token -Model "dynamic/non-clinical-default" -Prompt $cachePrompt
Write-Host ("Cache Call 1: status={0} cache={1} model={2}" -f $run1.StatusCode, $run1.CacheStatus, $run1.Model)
if ($run1.StatusCode -ne 200 -or $run1.CacheStatus -ne "MISS") {
  throw "Expected Call 1 status=200 and cf-aig-cache-status=MISS, got status=$($run1.StatusCode) cache=$($run1.CacheStatus)"
}

Start-Sleep -Milliseconds 750
$run2 = Invoke-GatewayChat -Endpoint $endpoint -Token $token -Model "dynamic/non-clinical-default" -Prompt $cachePrompt
Write-Host ("Cache Call 2: status={0} cache={1} model={2}" -f $run2.StatusCode, $run2.CacheStatus, $run2.Model)
if ($run2.StatusCode -ne 200 -or $run2.CacheStatus -ne "HIT") {
  throw "Expected Call 2 status=200 and cf-aig-cache-status=HIT, got status=$($run2.StatusCode) cache=$($run2.CacheStatus)"
}

$fallbackPrompt = "Non-clinical AI Gateway fallback verification ($nonce). Reply with OK only."
$fallbackRun = Invoke-GatewayChat -Endpoint $endpoint -Token $token -Model "dynamic/non-clinical-fallback-probe" -Prompt $fallbackPrompt -SkipCache
Write-Host ("Fallback Probe: status={0} cache={1} resolved_model={2}" -f $fallbackRun.StatusCode, $fallbackRun.CacheStatus, $fallbackRun.Model)
if ($fallbackRun.StatusCode -ne 200 -or $fallbackRun.Model -notlike "*granite-4.0-h-micro*") {
  throw "Expected Fallback Probe status=200 and resolved_model=*granite-4.0-h-micro*, got status=$($fallbackRun.StatusCode) model=$($fallbackRun.Model)"
}

Write-Host "AI_GATEWAY_SMOKE_TEST_PASSED"
