# BloodHound Enterprise exposure and findings monitor

This PowerShell proof of concept checks one Active Directory domain at a time. Each run compares the domain exposure percentage with the previous successful check and reports findings BloodHound first recorded between the two checks. Either signal independently triggers an alert. For example, a move from 1% to 2% triggers an alert even with zero new findings. A new finding also triggers an alert if exposure stays at 1% or decreases.

The first successful run records the current exposure as the baseline. The 1% in the example is a starting observation. Each subsequent run compares against the immediately preceding successful check.

## Requirements

- Windows PowerShell 5.1 or later and HTTPS access to a BloodHound Enterprise tenant with a trusted certificate.
- A BloodHound API token ID and key whose account can read the available domains and attack path findings endpoints.
- A writable local directory for check history. Both modes use `monitor-data` next to the script by default.

The tenant's **Settings → API Explorer** shows its deployed endpoints and filters. Confirm the first check's exposure against the domain view for the same domain. [SpecterOps API guide](https://bloodhound.specterops.io/integrations/bloodhound-api/working-with-api)

## Local testing with .env

The script automatically reads `.env` beside the script, including when launched from a different working directory. If your checkout has no `.env`, copy the template once:

```powershell
Copy-Item -LiteralPath .env.example -Destination .env
```

Fill in `BHE_BASE_URL`, `BHE_TOKEN_ID`, and `BHE_TOKEN_KEY`. Set `BHE_DOMAIN_ID` to the AD domain SID for unattended checks, or leave it blank to choose a domain using `-Interactive`. Optional settings are `BHE_STATE_DIRECTORY` and `BHE_PAGE_SIZE`. Relative state directories set in configuration resolve beside the script.

```powershell
.\Get-BHEExposureFindings.ps1 -Interactive
.\Get-BHEExposureFindings.ps1
.\Get-BHEExposureFindings.ps1 -DomainId 'S-1-5-21-1000000001-1000000002-1000000003'
```

Explicit `-BaseUrl`, `-DomainId`, `-StateDirectory`, and `-PageSize` parameters take precedence over process environment variables, which take precedence over `.env`. `-CredentialPath` takes precedence over token settings. The script reads the token ID and key together from the process environment when either token variable is set there, or together from `.env` otherwise.

Use one `NAME=value` per line. Whole-line comments and single- or double-quoted values are supported. Values are read literally, including any `#`, `=`, or `$` inside a value. The local `.env` contains plaintext credentials and is Git-ignored. Share `.env.example` with blank credentials.

## Interactive check

```powershell
.\Get-BHEExposureFindings.ps1 -Interactive
```

Enter the tenant HTTPS origin and API credentials when prompted. The token key prompt masks input. Select a collected AD domain from the menu and note its SID for unattended runs. If supplied, `-BaseUrl`, `-DomainId`, and `-CredentialPath` skip their respective prompts. The script displays the comparison, any newly recorded findings, and the path to the full JSON report.

## Unattended check

Set `BHE_TOKEN_ID` and `BHE_TOKEN_KEY` in the process environment through your secret store, or create a Windows-encrypted PowerShell credential file. Run the following provisioning command on the same machine and under the same Windows account that will run the check. Enter the API token ID in the username field and the API token key in the password field.

```powershell
Get-Credential -Message 'Enter the BloodHound token ID and token key' |
    Export-Clixml -LiteralPath 'C:\Git\BHEGetExposureFindings\bhe-token.clixml'
```

```powershell
.\Get-BHEExposureFindings.ps1 `
    -BaseUrl 'https://example.bloodhoundenterprise.io' `
    -DomainId 'S-1-5-21-1000000001-1000000002-1000000003' `
    -CredentialPath 'C:\Git\BHEGetExposureFindings\bhe-token.clixml'
```

`BHE_BASE_URL` and `BHE_DOMAIN_ID` can supply the first two values. When using process environment credentials, omit `-CredentialPath`. Use the same `-StateDirectory` in both modes to share history when overriding the default.

For a daily run in Windows Task Scheduler, set a daily trigger and use `powershell.exe` as the program with arguments like these. Use the Windows account that provisioned the credential file and choose a time after the usual BloodHound analysis cycle.

```text
-NoProfile -NonInteractive -File "C:\Git\BHEGetExposureFindings\Get-BHEExposureFindings.ps1" -BaseUrl "https://example.bloodhoundenterprise.io" -DomainId "S-1-5-21-1000000001-1000000002-1000000003" -CredentialPath "C:\Git\BHEGetExposureFindings\bhe-token.clixml"
```

Each successful unattended check emits one JSON object to stdout. The scheduler can use the saved report files even when it does not capture stdout. Scheduled consumers should use `alert` to decide when to send a notification and the process exit code to detect a failed check. Exit code `0` means the check completed, including when it raised an alert. Exit code `1` means it failed. The script produces local output for integration with your own notification system.

## API flow

| Step | Endpoint | Headers or query parameters used | What the script does |
| --- | --- | --- | --- |
| 1. Sign each request | Every GET below | Headers `Authorization: bhesignature <token-id>`, `RequestDate`, `Signature`, and `Accept: application/json` | Chain HMAC-SHA256 over the method and exact path and query, the UTC request hour, and the empty GET body. Base64-encode the final digest. [SpecterOps PowerShell signing example](https://github.com/SpecterOps/bloodhound-docs/blob/main/docs/assets/Get-BloodHoundAPISignature.ps1) |
| 2. Read domain exposure | `GET /api/v2/available-domains` | No query parameters | Select the collected AD domain by SID and read `data[].impactValue`. A value of `1` represents 1%. [Domain selector schema](https://bloodhound.specterops.io/reference/search/get-available-domains) · [SpecterOps API example](https://github.com/SpecterOps/bloodhound-docs/blob/main/docs/assets/apiclient.py) |
| 3. Read active findings | `GET /api/v2/attack-paths/findings` | `environment_id=<domain-SID>`<br>`first_seen=gte:<previous-check-UTC>`<br>`status=eq:active`<br>`sort_by=id`<br>`skip=0` initially<br>`limit=<page-size>` (default 100) | Get newly recorded active findings of both list and relationship types. Increment `skip` by the number of rows received until the response's `count` is reached. [Findings endpoint](https://bloodhound.specterops.io/reference/attack-paths/list-attack-path-findings) |
| 4. Read findings with other statuses | `GET /api/v2/attack-paths/findings` | Same query parameters as step 3 with `status=neq:active`. Restart `skip` at 0. | Include newly recorded findings in other statuses, such as accepted or remediated. [String filter predicates](https://github.com/SpecterOps/BloodHound/blob/main/packages/go/openapi/src/schemas/api.params.predicate.filter.string.yaml) |
| 5. Compare and save | Local processing | Previous successful report and current check start time (UTC) | Keep findings first seen before the current check started. Compare exposure in percentage points and save the JSON report as the next checkpoint. |

On the first run, steps 3 and 4 use the current check's start time as the `first_seen` lower bound. This probes both queries while leaving the reporting window empty. On subsequent runs, findings at the current check's start time belong to the next run.

## Reading the result

| Field | Meaning |
| --- | --- |
| `status` | `baseline` on the first run, `alert` when either signal triggers, or `ok` otherwise |
| `previousCheckUtc`, `checkedAtUtc` | UTC boundaries for finding detection |
| `previousExposurePercent`, `currentExposurePercent`, `exposureDeltaPercentagePoints` | Exposure values and their difference |
| `exposureIncreased`, `newFindingCount` | The two alert signals |
| `newFindings` | API records for the reporting window, including IDs, severity, status, principal details, and observation times when available |
| `reportPath` | Local path to the saved report |

For example, an increase from 1% to 2% produces `exposureIncreased: true` and `exposureDeltaPercentagePoints: 1`. A flat 1% with three newly recorded findings produces `exposureIncreased: false` and `newFindingCount: 3`. Both checks set `alert: true`.

Check files accumulate under a tenant-and-domain-specific subdirectory. The newest report in that directory is the baseline for the next run. Keep that report when pruning older history. A lock prevents simultaneous checks for the same tenant and domain in the same state directory. API errors and detected pagination inconsistencies leave the last published checkpoint available for a retry.

Findings are based on BloodHound's `first_seen` timestamp. Changes to the severity or status of a previously created record fall outside this check. A finding that BloodHound no longer returns, or publishes after the checkpoint with a backdated timestamp, can be missed. The exposure endpoint and findings endpoint are read separately, so analysis can update between those reads. Reports may contain internal domain and principal details. Store them with access appropriate for that data.

## Example interactive output

```text
SUGAFOOT.LOCAL [S-1-5-21-2978626697-2919285674-1551309376]
Alert triggered.
Exposure: 100% -> 100% (0 percentage points)
New findings: 4

  id severity finding                                     status source_principal_name             target_principal_name          first_seen
  -- -------- -------                                     ------ ---------------------             ---------------------          ----------
2646 critical T0CoerceAndRelayNTLMToADCS                  active AUTHENTICATED USERS@SUGAFOOT.LOCAL DC01-SERVER-2022.SUGAFOOT.LOCAL 2026-12-07T10...
2647 critical T0CoerceAndRelayNTLMToADCS                  active AUTHENTICATED USERS@SUGAFOOT.LOCAL DC02-SERVER-2025.SUGAFOOT.LOCAL 2026-12-07T10...
2648 critical LargeDefaultGroupsCoerceAndRelayNTLMToADCS active AUTHENTICATED USERS@SUGAFOOT.LOCAL DC01-SERVER-2022.SUGAFOOT.LOCAL 2026-12-07T10...
2649 critical LargeDefaultGroupsCoerceAndRelayNTLMToADCS active AUTHENTICATED USERS@SUGAFOOT.LOCAL DC02-SERVER-2025.SUGAFOOT.LOCAL 2026-12-07T10...
```

## Example non-interactive output

```powershell
.\Get-BHEExposureFindings.ps1 -DomainId S-1-5-21-2978626697-2919285674-1551309376
```

```json
{"schemaVersion":1,"status":"ok","alert":false,"tenant":"https://testtenant.bloodhoundenterprise.io","domainId":"S-1-5-21-2978626697-2919285674-1551309376","domainName":"SUGAFOOT.LOCAL","previousCheckUtc":"2026-12-07T10:34:01.1002702Z","checkedAtUtc":"2026-12-07T10:52:37.2978120Z","previousExposurePercent":100,"currentExposurePercent":100,"exposureDeltaPercentagePoints":0,"exposureIncreased":false,"newFindingCount":0,"newFindings":[],"reportPath":"C:\\Git\\BHEGetExposureFindings\\monitor-data\\be5fd73a50cc6c7fc3af6ce2f25fd84afa18a22a76d8f7a1e88ebb7cda84e88d\\check-20261207T1052372978120Z.json"}
```
