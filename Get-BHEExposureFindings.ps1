#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$Interactive,
    [string]$BaseUrl,
    [string]$DomainId,
    [string]$CredentialPath,
    [string]$StateDirectory,
    [ValidateRange(1, 500)]
    [int]$PageSize = 100
)

$ErrorActionPreference = 'Stop'

function Read-BheEnvFile {
    param([string]$Path)

    $settings = @{}
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $settings
    }

    $lineNumber = 0
    foreach ($line in (Get-Content -LiteralPath $Path -Encoding UTF8)) {
        $lineNumber++
        $entry = $line.Trim()
        if ($entry.Length -eq 0 -or $entry.StartsWith('#')) {
            continue
        }
        if ($entry -notmatch '^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') {
            throw "Expected NAME=value on line $lineNumber in .env."
        }
        $name = $Matches[1]
        $value = $Matches[2]
        if ($value.StartsWith('"') -or $value.StartsWith("'")) {
            if ($value.Length -lt 2 -or $value[0] -ne $value[$value.Length - 1]) {
                throw "Expected matching quotes on line $lineNumber in .env."
            }
            $value = $value.Substring(1, $value.Length - 2)
        }
        $settings[$name] = $value
    }
    return $settings
}

function Get-BheSetting {
    param([string]$Name)

    $value = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($value)) {
        return $localSettings[$Name]
    }
    return $value
}

function Get-HmacSha256 {
    param([byte[]]$Key, [byte[]]$Message)

    $hmac = [System.Security.Cryptography.HMACSHA256]::new($Key)
    try {
        return ,$hmac.ComputeHash($Message)
    }
    finally {
        $hmac.Dispose()
    }
}

function ConvertFrom-BheJson {
    param([string]$Json)

    # Keep API timestamps at their original precision on PowerShell versions with date conversion.
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {
        return (ConvertFrom-Json -InputObject $Json -DateKind String)
    }
    return (ConvertFrom-Json -InputObject $Json)
}

function Invoke-BheGet {
    param([string]$RequestTarget)

    $uri = [uri]($origin + $RequestTarget)
    $timestamp = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [cultureinfo]::InvariantCulture)
    $utf8 = [System.Text.Encoding]::UTF8
    $operationKey = Get-HmacSha256 $tokenKeyBytes ($utf8.GetBytes('GET' + $uri.PathAndQuery))
    $dateKey = Get-HmacSha256 $operationKey ($utf8.GetBytes($timestamp.Substring(0, 13)))
    $signature = [Convert]::ToBase64String((Get-HmacSha256 $dateKey ([byte[]]@())))
    $headers = @{
        Authorization = "bhesignature $tokenId"
        RequestDate   = $timestamp
        Signature     = $signature
        Accept        = 'application/json'
    }

    try {
        $response = Invoke-WebRequest -Uri $uri -Method Get -Headers $headers -UseBasicParsing `
            -MaximumRedirection 0 -TimeoutSec 60
    }
    catch {
        $endpoint = $uri.AbsolutePath
        $httpResponse = $_.Exception.Response
        if ($null -ne $httpResponse) {
            throw "GET $endpoint failed with HTTP $([int]$httpResponse.StatusCode). Check tenant API access and the API Explorer."
        }
        throw "GET $endpoint failed. Check the tenant URL, connectivity, and TLS trust."
    }
    if ([int]$response.StatusCode -ne 200) {
        throw "GET $($uri.AbsolutePath) returned HTTP $($response.StatusCode)."
    }
    return (ConvertFrom-BheJson $response.Content)
}

function Get-CollectedAdDomain {
    $response = Invoke-BheGet '/api/v2/available-domains'
    if ($response.data -isnot [array]) {
        throw 'The available-domains response did not contain a data array.'
    }
    $response.data | Where-Object { $_.collected -eq $true -and $_.id -match '^S-1-5-21(-[0-9]+){3}$' }
}

function Get-ExposurePercent {
    param($Value)

    $percent = [decimal]0
    if ($null -eq $Value -or -not [decimal]::TryParse([string]$Value, [ref]$percent) -or
        $percent -lt 0 -or $percent -gt 100) {
        throw 'Expected a numeric domain exposure percentage from 0 to 100.'
    }
    return $percent
}

function Get-BheNewFinding {
    param([DateTimeOffset]$From, [DateTimeOffset]$To)

    $environment = [uri]::EscapeDataString($DomainId)
    $since = [uri]::EscapeDataString('gte:' + $From.UtcDateTime.ToString('o'))
    $ids = [System.Collections.Generic.HashSet[long]]::new()

    # Override the default active-only view by querying two complementary status filters.
    foreach ($statusFilter in @('eq:active', 'neq:active')) {
        $status = [uri]::EscapeDataString($statusFilter)
        $skip = 0
        $total = $null
        do {
            $target = '/api/v2/attack-paths/findings?environment_id={0}&first_seen={1}&status={2}&sort_by=id&skip={3}&limit={4}' -f
                $environment, $since, $status, $skip, $PageSize
            $page = Invoke-BheGet $target
            if ($null -eq $page.count -or $null -eq $page.skip -or $page.skip -ne $skip -or
                $page.count -lt 0 -or ($null -ne $total -and $page.count -ne $total)) {
                throw 'Findings pagination changed or returned invalid metadata. Rerun the check.'
            }
            $total = [long]$page.count
            # Some API versions serialize an empty result as null.
            $rows = @()
            if ($page.data -is [array]) {
                $rows = $page.data
            }
            elseif ($total -ne 0 -or $null -ne $page.data) {
                throw 'The findings response did not contain a data array.'
            }
            if (($rows.Count -eq 0 -and $skip -lt $total) -or ($skip + $rows.Count -gt $total)) {
                throw 'Findings pagination ended unexpectedly. Rerun the check.'
            }
            foreach ($row in $rows) {
                $id = 0L
                $firstSeen = [DateTimeOffset]::MinValue
                if ($row.first_seen -is [DateTime]) {
                    $firstSeen = [DateTimeOffset]$row.first_seen
                }
                elseif (-not [DateTimeOffset]::TryParse([string]$row.first_seen, [ref]$firstSeen)) {
                    throw 'A finding row lacked a valid first_seen timestamp.'
                }
                if ($row.environment_id -ne $DomainId -or
                    [string]::IsNullOrWhiteSpace($row.status) -or
                    (($row.status -eq 'active') -ne ($statusFilter -eq 'eq:active')) -or
                    -not [long]::TryParse([string]$row.id, [ref]$id) -or $id -le 0 -or
                    $firstSeen -lt $From) {
                    throw 'A finding row did not match the requested filters or lacked a valid ID.'
                }
                if (-not $ids.Add($id)) {
                    throw "Finding $id appeared more than once while paging. Rerun the check."
                }
                # Rows at or after this check's cutoff belong to the next check.
                if ($firstSeen -lt $To) {
                    $row
                }
            }
            $skip += $rows.Count
        } while ($skip -lt $total)
    }
}

function Write-InteractiveReport {
    param($Report, [string]$Path)

    Write-Host ''
    Write-Host "$($Report.domainName) [$($Report.domainId)]"
    switch ($Report.status) {
        'baseline' { Write-Host "Baseline recorded at $($Report.currentExposurePercent)% exposure." }
        'alert' { Write-Host 'Alert triggered.' -ForegroundColor Yellow }
        'ok' { Write-Host 'No exposure increase or new findings.' }
    }
    if ($Report.status -ne 'baseline') {
        Write-Host ("Exposure: {0}% -> {1}% ({2:+0.##;-0.##;0} percentage points)" -f
            $Report.previousExposurePercent, $Report.currentExposurePercent, $Report.exposureDeltaPercentagePoints)
        Write-Host "New findings: $($Report.newFindingCount)"
        if ($Report.newFindingCount -gt 0) {
            $Report.newFindings |
                Format-Table id, severity, finding, status, source_principal_name, target_principal_name, first_seen -AutoSize |
                Out-Host
        }
    }
    Write-Host "JSON report: $Path"
}

$tokenKeyBytes = $null
$lock = $null
$tempReport = $null

try {
    $localSettings = Read-BheEnvFile (Join-Path $PSScriptRoot '.env')
    if (-not $PSBoundParameters.ContainsKey('BaseUrl')) {
        $BaseUrl = Get-BheSetting 'BHE_BASE_URL'
    }
    if (-not $PSBoundParameters.ContainsKey('DomainId')) {
        $DomainId = Get-BheSetting 'BHE_DOMAIN_ID'
    }
    if (-not $PSBoundParameters.ContainsKey('StateDirectory')) {
        $StateDirectory = Get-BheSetting 'BHE_STATE_DIRECTORY'
        if ($StateDirectory -and -not [IO.Path]::IsPathRooted($StateDirectory)) {
            $StateDirectory = Join-Path $PSScriptRoot $StateDirectory
        }
    }
    if (-not $PSBoundParameters.ContainsKey('PageSize')) {
        $configuredPageSize = Get-BheSetting 'BHE_PAGE_SIZE'
        if (-not [string]::IsNullOrWhiteSpace($configuredPageSize)) {
            $parsedPageSize = 0
            if (-not [int]::TryParse($configuredPageSize, [ref]$parsedPageSize) -or
                $parsedPageSize -lt 1 -or $parsedPageSize -gt 500) {
                throw 'BHE_PAGE_SIZE must be an integer from 1 to 500.'
            }
            $PageSize = $parsedPageSize
        }
    }

    if ($Interactive -and [string]::IsNullOrWhiteSpace($BaseUrl)) {
        $BaseUrl = Read-Host 'BloodHound Enterprise HTTPS URL'
    }
    $tenant = $null
    if (-not [uri]::TryCreate($BaseUrl, [UriKind]::Absolute, [ref]$tenant) -or $tenant.Scheme -ne 'https' -or
        $tenant.AbsolutePath -ne '/' -or $tenant.UserInfo -or $tenant.Query -or $tenant.Fragment) {
        throw 'Supply the tenant HTTPS origin via -BaseUrl or BHE_BASE_URL in the environment or .env.'
    }
    $origin = $tenant.GetLeftPart([UriPartial]::Authority)

    if ($CredentialPath) {
        $credential = Import-Clixml -LiteralPath $CredentialPath
        if ($credential -isnot [pscredential]) {
            throw 'The credential file must contain a PowerShell credential.'
        }
        $tokenId = $credential.UserName
        $tokenKey = $credential.GetNetworkCredential().Password
    }
    else {
        $tokenId = $env:BHE_TOKEN_ID
        $tokenKey = $env:BHE_TOKEN_KEY
        if ([string]::IsNullOrWhiteSpace($tokenId) -and [string]::IsNullOrWhiteSpace($tokenKey)) {
            $tokenId = $localSettings['BHE_TOKEN_ID']
            $tokenKey = $localSettings['BHE_TOKEN_KEY']
        }
        if ($Interactive -and ([string]::IsNullOrWhiteSpace($tokenId) -or [string]::IsNullOrWhiteSpace($tokenKey))) {
            $tokenId = (Read-Host 'API token ID').Trim()
            $secureKey = Read-Host 'API token key' -AsSecureString
            $tokenKey = [System.Net.NetworkCredential]::new('', $secureKey).Password
            $secureKey.Dispose()
        }
    }
    if ([string]::IsNullOrWhiteSpace($tokenId) -or [string]::IsNullOrWhiteSpace($tokenKey)) {
        throw 'Supply BHE_TOKEN_ID and BHE_TOKEN_KEY in the environment or .env, or use -CredentialPath.'
    }
    $tokenKeyBytes = [System.Text.Encoding]::UTF8.GetBytes($tokenKey)
    $tokenKey = $null

    if ($Interactive -and [string]::IsNullOrWhiteSpace($DomainId)) {
        $domains = @(Get-CollectedAdDomain | Sort-Object name, id)
        if ($domains.Count -eq 0) {
            throw 'No collected AD domains were returned.'
        }
        Write-Host ''
        for ($index = 0; $index -lt $domains.Count; $index++) {
            Write-Host ('{0}. {1} [{2}]' -f ($index + 1), $domains[$index].name, $domains[$index].id)
        }
        Write-Host 'Q. Quit'
        do {
            $choice = Read-Host 'Select an AD domain'
            if ($choice -eq 'q') {
                return
            }
            $selection = 0
            $valid = [int]::TryParse($choice, [ref]$selection) -and $selection -ge 1 -and $selection -le $domains.Count
        } until ($valid)
        $DomainId = $domains[$selection - 1].id
    }
    if ($DomainId -notmatch '^S-1-5-21(-[0-9]+){3}$') {
        throw 'Supply an Active Directory domain SID via -DomainId or BHE_DOMAIN_ID in the environment or .env.'
    }
    $DomainId = $DomainId.ToUpperInvariant()

    # Each tenant/domain pair has an independent report history and exclusive run lock.
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $scope = [System.Text.Encoding]::UTF8.GetBytes("$origin/$DomainId")
        $scopeId = [BitConverter]::ToString($sha256.ComputeHash($scope)).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $sha256.Dispose()
    }
    if ([string]::IsNullOrWhiteSpace($StateDirectory)) {
        $StateDirectory = Join-Path $PSScriptRoot 'monitor-data'
    }
    $stateRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($StateDirectory)
    $scopeDirectory = Join-Path $stateRoot $scopeId
    $null = [IO.Directory]::CreateDirectory($scopeDirectory)
    try {
        $lock = [IO.File]::Open((Join-Path $scopeDirectory 'run.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    }
    catch [IO.IOException] {
        throw 'Could not acquire the monitor lock. Check for another run using the same state directory.'
    }

    # The newest published report is also the checkpoint for the next run.
    $previousFile = Get-ChildItem -LiteralPath $scopeDirectory -File -Filter 'check-*.json' |
        Sort-Object Name -Descending | Select-Object -First 1
    $previous = $from = $previousExposure = $delta = $null
    if ($previousFile) {
        $previous = ConvertFrom-BheJson (Get-Content -LiteralPath $previousFile.FullName -Raw -Encoding UTF8)
        if ($previous.schemaVersion -ne 1 -or $previous.tenant -ne $origin -or $previous.domainId -ne $DomainId -or
            $null -eq $previous.checkedAtUtc) {
            throw 'The latest report does not contain a valid checkpoint for this tenant and domain.'
        }
        $from = [DateTimeOffset]$previous.checkedAtUtc
        $previousExposure = Get-ExposurePercent $previous.currentExposurePercent
    }
    $checkedAt = [DateTimeOffset]::UtcNow
    if ($null -ne $from -and $checkedAt -le $from) {
        throw 'The check time must be later than the previous checkpoint. Verify the system clock.'
    }
    $domain = @(Get-CollectedAdDomain | Where-Object id -EQ $DomainId)
    if ($domain.Count -ne 1) {
        throw "Expected one collected Active Directory domain with SID $DomainId."
    }
    $exposure = Get-ExposurePercent $domain[0].impactValue

    # A baseline probes the findings endpoint with an empty reporting window.
    $queryFrom = $checkedAt
    if ($null -ne $from) {
        $queryFrom = $from
        $delta = $exposure - $previousExposure
    }
    $findings = @(Get-BheNewFinding -From $queryFrom -To $checkedAt)
    $exposureIncreased = $null -ne $delta -and $delta -gt 0
    $alert = $exposureIncreased -or $findings.Count -gt 0
    $status = 'baseline'
    if ($alert) {
        $status = 'alert'
    }
    elseif ($null -ne $from) {
        $status = 'ok'
    }

    $reportPath = Join-Path $scopeDirectory ('check-' + $checkedAt.UtcDateTime.ToString('yyyyMMddTHHmmssfffffffZ') + '.json')
    $report = [ordered]@{
        schemaVersion                 = 1
        status                        = $status
        alert                         = $alert
        tenant                        = $origin
        domainId                      = $DomainId
        domainName                    = $domain[0].name
        previousCheckUtc              = $previous.checkedAtUtc
        checkedAtUtc                  = $checkedAt.UtcDateTime.ToString('o')
        previousExposurePercent       = $previousExposure
        currentExposurePercent        = $exposure
        exposureDeltaPercentagePoints = $delta
        exposureIncreased             = $exposureIncreased
        newFindingCount               = $findings.Count
        newFindings                   = $findings
        reportPath                    = $reportPath
    }
    $json = ConvertTo-Json -InputObject $report -Depth 20
    $tempReport = Join-Path $scopeDirectory ([guid]::NewGuid().ToString('N') + '.tmp')
    [IO.File]::WriteAllText($tempReport, $json, [System.Text.UTF8Encoding]::new($false))
    [IO.File]::Move($tempReport, $reportPath)
    $tempReport = $null

    if ($Interactive) {
        Write-InteractiveReport $report $reportPath
    }
    else {
        ConvertTo-Json -InputObject $report -Depth 20 -Compress
    }
}
catch {
    [Console]::Error.WriteLine("BloodHound exposure check failed. $($_.Exception.Message)")
    exit 1
}
finally {
    if ($lock) {
        $lock.Dispose()
    }
    if ($tempReport -and [IO.File]::Exists($tempReport)) {
        [IO.File]::Delete($tempReport)
    }
    if ($tokenKeyBytes) {
        [Array]::Clear($tokenKeyBytes, 0, $tokenKeyBytes.Length)
    }
}
