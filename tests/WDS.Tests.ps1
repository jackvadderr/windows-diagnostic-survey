<#
.SYNOPSIS
    Executes the isolated contract test suite for Windows Diagnostic Survey (WDS).

.DESCRIPTION
    The suite parses and dot-sources WDS.ps1, validates deterministic helper behavior, report
    formatting, TXT-only persistence, and all diagnostic modules. Collectors and executables are
    replaced by local mocks: no real WMI, Registry, event log, network request, repair, reboot,
    or native diagnostic command is executed.

.NOTES
    A unique temporary directory holds report and SetupAPI fixtures. The finally block restores
    every overridden environment value and removes only that validated temporary directory.
    Run with: powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\WDS.Tests.ps1
#>

# Fail immediately on an unexpected infrastructure error; expected assertions are accumulated below.
$ErrorActionPreference = 'Stop'

# Resolve all paths from this test file, never from the caller's current directory.
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$scriptPath = Join-Path $root 'WDS.ps1'
# Keep assertion state separate from the WDS state loaded later by dot-sourcing.
$failures = New-Object System.Collections.ArrayList
$assertionCount = 0
# These variables allow the finally block to restore and remove only resources created by this suite.
$temporaryRoot = $null
$originalWdRoot = $null
$originalSystemRoot = $null

# Records an assertion failure without aborting the suite, so one run reports all detected regressions.
function Add-TestFailure {
    param([string]$Message)
    [void]$script:failures.Add($Message)
}

# Compares values using PowerShell equality and increments the visible assertion count.
function Assert-Equal {
    param([string]$Name, $Actual, $Expected)
    $script:assertionCount++
    if ($Actual -ne $Expected) {
        Add-TestFailure "$Name expected [$Expected] but was [$Actual]"
    }
}

# Records whether a boolean condition is true.
function Assert-True {
    param([string]$Name, [bool]$Condition)
    $script:assertionCount++
    if (-not $Condition) {
        Add-TestFailure "$Name was false"
    }
}

# Records whether text matches a regular expression used by a structural or report assertion.
function Assert-Match {
    param([string]$Name, [string]$Actual, [string]$Pattern)
    $script:assertionCount++
    if ($Actual -notmatch $Pattern) {
        Add-TestFailure "$Name did not match [$Pattern]"
    }
}

# Returns a single WDS result by its stable module and check identifiers.
function Get-TestResult {
    param([string]$Module, [string]$CheckId)
    return @($script:WdResults | Where-Object { $_.module -eq $Module -and $_.check_id -eq $CheckId }) | Select-Object -First 1
}

# Verifies that a specific module check exists and has the expected diagnostic status.
function Assert-ResultStatus {
    param([string]$Name, [string]$Module, [string]$CheckId, [string]$Status)
    $item = Get-TestResult -Module $Module -CheckId $CheckId
    Assert-True "$Name-result-exists" ($null -ne $item)
    if ($null -ne $item) {
        $script:assertionCount++
        if ($item.status -ne $Status) {
            $evidence = ([string]$item.evidence -replace "`r?`n", ' | ')
            Add-TestFailure "$Name-status expected [$Status] but was [$($item.status)]. Evidence: $evidence"
        }
    }
}

# Verifies the universal result contract for every result emitted by a module scenario.
function Assert-ModuleContract {
    param([string]$Name, [string]$Module)
    $items = @($script:WdResults | Where-Object { $_.module -eq $Module })
    Assert-True "$Name-has-results" ($items.Count -gt 0)
    foreach ($item in $items) {
        Assert-True "$Name-$($item.check_id)-status" (@('PASS','WARN','FAIL','SKIPPED','INCONCLUSIVE','COLLECTION_ERROR','NOT_APPLICABLE') -contains $item.status)
        foreach ($field in @('module','check_id','evidence','interpretation','recommendation','source','title','objective','severity','impact')) {
            Assert-True "$Name-$($item.check_id)-$field" (-not [string]::IsNullOrWhiteSpace([string]$item[$field]))
        }
    }
}

# Stage 1: parser validation must succeed before the implementation is loaded into this test session.
$tokens = $null
$parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors -and $parseErrors.Count -gt 0) {
    $parseErrors | ForEach-Object { Add-TestFailure "Parse: $($_.Message)" }
}

# Dot-sourcing exposes WDS functions without entering its interactive menu.
if ($failures.Count -eq 0) {
    . $scriptPath
}

try {
    # Stage 2: product identity, in-code documentation, and deterministic helper functions.
    Assert-True 'script-exists' (Test-Path -LiteralPath $scriptPath -PathType Leaf)
    Assert-True 'legacy-script-name-removed' (-not (Test-Path -LiteralPath (Join-Path $root 'WinDiag.ps1') -PathType Leaf))
    $scriptContent = Get-Content -LiteralPath $scriptPath -Raw
    Assert-Match 'wds-brand-header' $scriptContent 'Windows Diagnostic Survey \(WDS\)'
    Assert-Match 'wds-report-prefix' $scriptContent 'WDS-'
    Assert-Match 'wds-entry-point' $scriptContent 'function Start-WDS'
    Assert-Match 'script-overview-comment' $scriptContent '(?m)^# Windows Diagnostic Survey \(WDS\)\r?$'
    Assert-Match 'process-capture-drains-complete-output' $scriptContent 'ReadToEndAsync\(\)'
    Assert-True 'process-capture-does-not-use-line-events' ($scriptContent -notmatch 'OutputDataReceived|BeginOutputReadLine')
    Assert-Match 'process-capture-uses-oem-encoding' $scriptContent 'OEMCodePage'
    foreach ($functionName in @('New-WdResult','Test-WdStartupEnvironment','Invoke-SystemIntegrity','Invoke-RegistryInspector','Invoke-EventAnalyzer','Invoke-DriverInspector','Invoke-StorageInspector','Invoke-NetworkDiagnostics','Invoke-MemoryInspector','Invoke-SystemConfiguration','Start-WDS')) {
        Assert-Match "documented-$functionName" $scriptContent ("(?s)<#.*?\.SYNOPSIS.*?function\s+" + [regex]::Escape($functionName))
    }
    # Enforce adjacent documentation for every helper and mock in this test suite as well.
    $testSourceLines = @(Get-Content -LiteralPath $MyInvocation.MyCommand.Path)
    $undocumentedTestFunctions = New-Object System.Collections.ArrayList
    for ($lineIndex = 0; $lineIndex -lt $testSourceLines.Count; $lineIndex++) {
        if ($testSourceLines[$lineIndex] -notmatch '^function\s+([^\s{]+)') { continue }
        $testFunctionName = $Matches[1]
        $previousLine = ''
        if ($lineIndex -gt 0) { $previousLine = $testSourceLines[$lineIndex - 1].Trim() }
        if ($previousLine -notmatch '^#') { [void]$undocumentedTestFunctions.Add($testFunctionName) }
    }
    Assert-Equal 'all-test-functions-have-adjacent-documentation' $undocumentedTestFunctions.Count 0
    foreach ($functionName in @($undocumentedTestFunctions)) {
        Add-TestFailure "undocumented test function: $functionName"
    }
    $sourceLines = @(Get-Content -LiteralPath $scriptPath)
    $undocumentedFunctions = New-Object System.Collections.ArrayList
    for ($lineIndex = 0; $lineIndex -lt $sourceLines.Count; $lineIndex++) {
        if ($sourceLines[$lineIndex] -notmatch '^function\s+([^\s{]+)') { continue }
        $previousLine = ''
        if ($lineIndex -gt 0) { $previousLine = $sourceLines[$lineIndex - 1].Trim() }
        if ($previousLine -notmatch '^#') { [void]$undocumentedFunctions.Add($Matches[1]) }
    }
    Assert-Equal 'all-functions-have-adjacent-documentation' $undocumentedFunctions.Count 0
    foreach ($functionName in @($undocumentedFunctions)) {
        Add-TestFailure "undocumented function: $functionName"
    }
    $readmePath = Join-Path $root 'README.md'
    $readmeContent = Get-Content -LiteralPath $readmePath -Raw
    Assert-Match 'readme-uses-wds-script-name' $readmeContent 'WDS\.ps1'
    Assert-True 'readme-has-no-legacy-script-name' ($readmeContent -notmatch 'WinDiag\.ps1')

    Assert-True 'ipv4-valid' (Test-WdIPv4 '192.168.10.20')
    Assert-True 'ipv4-rejects-invalid-octet' (-not (Test-WdIPv4 '192.168.10.256'))
    Assert-True 'ipv4-rejects-unspecified' (-not (Test-WdIPv4 '0.0.0.0'))
    Assert-True 'ipv4-rejects-broadcast' (-not (Test-WdIPv4 '255.255.255.255'))
    Assert-True 'apipa-detected' (Test-WdApipaAddress '169.254.20.15')
    Assert-True 'regular-address-not-apipa' (-not (Test-WdApipaAddress '192.168.20.15'))

    Assert-Equal 'free-space-fail' (Get-WdFreeSpaceAssessment 4.9) 'FAIL'
    Assert-Equal 'free-space-warn' (Get-WdFreeSpaceAssessment 10) 'WARN'
    Assert-Equal 'free-space-pass' (Get-WdFreeSpaceAssessment 15) 'PASS'
    Assert-Equal 'rollup-fail-priority' (Get-WdRollupStatus @('PASS','WARN','FAIL')) 'FAIL'
    Assert-Equal 'rollup-warn-priority' (Get-WdRollupStatus @('PASS','WARN','COLLECTION_ERROR')) 'WARN'
    Assert-Equal 'rollup-skip-with-pass' (Get-WdRollupStatus @('PASS','SKIPPED')) 'INCONCLUSIVE'
    Assert-Equal 'rollup-not-applicable' (Get-WdRollupStatus @('NOT_APPLICABLE')) 'NOT_APPLICABLE'

    Assert-Equal 'sfc-pass' (Get-WdSfcAssessment -Text 'Windows Resource Protection did not find any integrity violations.' -ExitCode 0 -TimedOut $false -StartError '').Status 'PASS'
    Assert-Equal 'sfc-fail' (Get-WdSfcAssessment -Text 'Windows Resource Protection found corrupt files but was unable to fix some of them.' -ExitCode 0 -TimedOut $false -StartError '').Status 'FAIL'
    Assert-Equal 'sfc-timeout' (Get-WdSfcAssessment -Text '' -ExitCode $null -TimedOut $true -StartError '').Status 'INCONCLUSIVE'
    Assert-Equal 'sfc-start-error' (Get-WdSfcAssessment -Text '' -ExitCode $null -TimedOut $false -StartError 'access denied').Status 'COLLECTION_ERROR'
    Assert-Equal 'dism-pass' (Get-WdDismAssessment -Text 'No component store corruption detected.' -ExitCode 0 -TimedOut $false -StartError '').Status 'PASS'
    Assert-Equal 'dism-fail' (Get-WdDismAssessment -Text 'The component store is repairable.' -ExitCode 0 -TimedOut $false -StartError '').Status 'FAIL'
    Assert-Equal 'dism-unsupported-option' (Get-WdDismAssessment -Text 'Error: 87' -ExitCode 87 -TimedOut $false -StartError '').Status 'SKIPPED'
    Assert-Equal 'dism-unknown' (Get-WdDismAssessment -Text 'The operation completed successfully.' -ExitCode 0 -TimedOut $false -StartError '').Status 'INCONCLUSIVE'

    Assert-Equal 'dns-pass' (Get-WdDnsAssessment -Resolved $true -IpReachable $false -FailedCount 0) 'PASS'
    Assert-Equal 'dns-warn-partial' (Get-WdDnsAssessment -Resolved $true -IpReachable $true -FailedCount 1) 'WARN'
    Assert-Equal 'dns-fail' (Get-WdDnsAssessment -Resolved $false -IpReachable $true -FailedCount 0) 'FAIL'
    Assert-Equal 'dns-inconclusive' (Get-WdDnsAssessment -Resolved $false -IpReachable $false -FailedCount 0) 'INCONCLUSIVE'
    Assert-Equal 'ping-loss' (Get-WdPingLossPercent 'Lost = 1 (25% loss)') 25
    Assert-Equal 'ping-average' (Get-WdPingAverageMs 'Average = 12ms') 12
    Assert-Equal 'ping-loss-portuguese' (Get-WdPingLossPercent 'Pacotes: Enviados = 10, Recebidos = 10, Perdidos = 0 (0% de perda)') 0
    Assert-Equal 'ping-average-portuguese' (Get-WdPingAverageMs 'Mínimo = 2ms, Máximo = 8ms, Média = 3ms') 3
    # CP850 bytes captured from localized Windows native-tool output must preserve each accent.
    $oemPortugueseBytes = [byte[]](0x45,0x6E,0x64,0x65,0x72,0x65,0x87,0x6F,0x20,0x66,0xA1,0x73,0x69,0x63,0x6F,0x20,0x64,0x69,0x6E,0x83,0x6D,0x69,0x63,0x6F,0x20,0x65,0x73,0x74,0xA0,0x74,0x69,0x63,0x6F)
    $oemPortuguese = [System.Text.Encoding]::GetEncoding(850)
    Assert-Equal 'oem-portuguese-character-bytes-are-decoded-correctly' ($oemPortuguese.GetString($oemPortugueseBytes)) 'Endereço físico dinâmico estático'

    Assert-True 'same-ipv4-subnet' (Test-WdSameIPv4Subnet -First '192.168.10.20' -Second '192.168.10.1' -Mask '255.255.255.0')
    Assert-True 'different-ipv4-subnet' (-not (Test-WdSameIPv4Subnet -First '192.168.10.20' -Second '192.168.11.1' -Mask '255.255.255.0'))
    Assert-True 'invalid-subnet-input' (-not (Test-WdSameIPv4Subnet -First 'invalid' -Second '192.168.10.1' -Mask '255.255.255.0'))

    $periodEnd = [datetime]'2026-12-17T12:00:00'
    Set-WdEventPeriod -Period '14 days' -EndTime $periodEnd
    Assert-Equal 'event-period-name' $script:WdEventPeriod '14 days'
    Assert-Equal 'event-period-start' $script:WdEventStart $periodEnd.AddDays(-14)
    Assert-Match 'event-period-display' (Format-WdEventWindow) '14 days'
    Assert-True 'event-module-uses-period' (Test-WdModuleUsesEventPeriod 'Event Analyzer')
    Assert-True 'system-module-does-not-use-period' (-not (Test-WdModuleUsesEventPeriod 'System Configuration'))

    $modernEvent = [pscustomobject]@{ TimeCreated = $periodEnd; Id = 41; ProviderName = 'Kernel-Power'; Message = 'Test event' }
    $legacyEvent = [pscustomobject]@{ TimeGenerated = $periodEnd; EventID = 1000; Source = 'Application Error'; Message = 'Legacy event' }
    $convertedEvents = @(ConvertTo-WdEventRecords @($modernEvent, $legacyEvent))
    Assert-Equal 'event-conversion-count' $convertedEvents.Count 2
    Assert-Equal 'event-conversion-modern-id' $convertedEvents[0].Id 41
    Assert-Equal 'event-conversion-legacy-provider' $convertedEvents[1].Provider 'Application Error'

    # Stage 3: report data model, prerequisite exclusion, formatting, and TXT-only persistence.
    Reset-WdRun
    $script:WdScope = 'Teste sintetico'
    Set-WdEventPeriod -Period '14 days' -EndTime $periodEnd
    $script:WdModuleTimings['Event Analyzer'] = 125
    $script:WdModuleTimings['System Configuration'] = 75
    New-WdResult -Module 'Event Analyzer' -CheckId 'MODULE_PREREQUISITES' -Status 'PASS' -Evidence 'Get-WinEvent available' -Interpretation 'Prerequisite available.' -Recommendation 'None.' -Source 'test' | Out-Null
    New-WdResult -Module 'Event Analyzer' -CheckId 'EVENT_KERNEL_POWER' -Status 'PASS' -Evidence 'No event 41 in selected period.' -Interpretation 'No unexpected shutdown was recorded.' -Recommendation 'None.' -Source 'test' -DurationMs 20 | Out-Null
    New-WdResult -Module 'Event Analyzer' -CheckId 'EVENT_APPLICATION' -Status 'WARN' -Evidence 'One application error was recorded.' -Interpretation 'An application error deserves review.' -Recommendation 'Review the application.' -Source 'test' -DurationMs 35 | Out-Null
    New-WdResult -Module 'System Configuration' -CheckId 'SYS_POWERSHELL' -Status 'PASS' -Evidence 'PowerShell test host.' -Interpretation 'The PowerShell environment was identified.' -Recommendation 'None.' -Source 'test' -DurationMs 10 | Out-Null

    $counts = Get-WdStatusCounts
    Assert-Equal 'prerequisite-excluded-from-pass-count' $counts.PASS 2
    Assert-Equal 'warning-count' $counts.WARN 1
    Assert-Equal 'not-applicable-count' $counts.NOT_APPLICABLE 0
    Assert-Equal 'diagnostic-item-count' @((Get-WdDiagnosticItems $script:WdResults)).Count 3
    $sorted = @(Get-WdSortedItems (Get-WdDiagnosticItems $script:WdResults))
    Assert-Equal 'sorted-results-prioritize-warnings' $sorted[0].check_id 'EVENT_APPLICATION'

    $report = Publish-WdReport
    Assert-Match 'report-id-prefix' $report.execution_id '^WDS-'
    Assert-Equal 'report-schema-version' $report.schema_version 2
    Assert-Equal 'report-prerequisite-count' $report.prerequisite_count 1
    Assert-Equal 'report-event-module-status' (@($report.modules | Where-Object { $_.name -eq 'Event Analyzer' })[0]).status 'WARN'
    Assert-Match 'report-event-window' $report.event_window '14 days'

    $textReport = Format-WdTextReport $report
    Assert-Match 'text-report-brand' $textReport 'Windows Diagnostic Survey \(WDS\)'
    Assert-Match 'text-report-prerequisite-section' $textReport 'PREREQUISITE'
    Assert-Match 'text-report-module-section' $textReport 'MODULE: Event analyzer'
    $interactiveSummary = (@(Format-WdInteractiveSummary -Report $report -LogPath 'C:\temp\wds.txt') -join "`n")
    Assert-Match 'interactive-summary-brand' $interactiveSummary 'Windows Diagnostic Survey \(WDS\)'
    Assert-Match 'interactive-summary-log-path' $interactiveSummary 'C:\\temp\\wds\.txt'

    $originalWdRoot = $script:WdRoot
    $temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) ('wds-tests-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $temporaryRoot -ErrorAction Stop | Out-Null
    $script:WdRoot = $temporaryRoot
    $savedPath = Save-WdReport -Report $report
    Assert-True 'report-save-uses-temporary-directory' ($savedPath.StartsWith($temporaryRoot, [StringComparison]::OrdinalIgnoreCase))
    Assert-Match 'saved-report-name' ([IO.Path]::GetFileName($savedPath)) '^WDS-.*\.txt$'
    Assert-True 'saved-report-exists' (Test-Path -LiteralPath $savedPath -PathType Leaf)
    Assert-Match 'saved-report-content' (Get-Content -LiteralPath $savedPath -Raw) 'Windows Diagnostic Survey \(WDS\)'
    Assert-True 'report-save-has-no-format-parameter' ((Get-Command Save-WdReport).Parameters.Keys -notcontains 'Format')
    Assert-True 'report-navigation-has-no-json-export' ($scriptContent -notmatch 'Exportar JSON')
    $formatRejected = $false
    try { Save-WdReport -Report $report -Format 'JSON' -ErrorAction Stop | Out-Null }
    catch [System.Management.Automation.ParameterBindingException] { $formatRejected = $true }
    Assert-True 'report-save-rejects-non-txt-format' $formatRejected

    # Stage 4: module contract tests use controlled collectors only. No real WMI, Registry,
    # event log, network connection, or native diagnostic executable is invoked.
    $originalSystemRoot = $env:SystemRoot
    $mockSystemRoot = Join-Path $temporaryRoot 'mock-system-root'
    New-Item -ItemType Directory -Path (Join-Path $mockSystemRoot 'INF') -Force | Out-Null
    $env:SystemRoot = $mockSystemRoot
    $setupLog = Join-Path $mockSystemRoot 'INF\setupapi.dev.log'
    $setupStampOld = (Get-Date).AddDays(-8).ToString('yyyy/MM/dd HH:mm:ss')
    $setupStampCurrent = (Get-Date).ToString('yyyy/MM/dd HH:mm:ss')
    [IO.File]::WriteAllText($setupLog, (">>>  Section start " + $setupStampOld + "`r`n<<<  Section end`r`n>>>  Section start " + $setupStampCurrent + "`r`n<<<  Section end`r`n"))

    $script:WdsMockDeviceFailure = $false
    $script:WdsMockNoHttpsResolution = $true
    $script:WdEnv = @{
        CaptionRaw = 'Windows Test Edition'
        Version = '10.0.22631'
        Build = '22631'
        Architecture = '64-bit'
        PowerShell = '5.1'
        Computer = 'WDS-TEST'
        IsAdmin = $true
        Major = 10
        Minor = 0
        ServicePackMajor = 0
        IsSupported = $true
    }

    # Suppresses UI output produced by module entry points during this noninteractive test.
    function Write-WdCenteredBlock { param([string[]]$Lines) }
    # Emits a deterministic successful prerequisite result instead of probing the host.
    function Add-WdModuleReadiness {
        param([string]$Module, [string[]]$NativeTools = @(), [string[]]$AnyCmdlets = @(), [bool]$RequiresAdmin = $false)
        New-WdResult -Module $Module -CheckId 'MODULE_PREREQUISITES' -Status 'PASS' -Evidence 'Mock prerequisites available.' -Interpretation 'The mocked prerequisites are available.' -Recommendation 'None.' -Source 'mock' | Out-Null
    }
    # Returns a fake native-tool path; no executable is started from this path.
    function Get-WdSystemTool { param([string]$FileName) return (Join-Path $temporaryRoot ("tools\\" + $FileName)) }
    # Replaces SFC/DISM execution with an explicit PASS result for orchestration coverage.
    function Invoke-WdImageCommand {
        param([string]$Module, [string]$CheckId, [string]$FileName, [string]$Arguments, [int]$TimeoutSeconds, [string]$Kind)
        New-WdResult -Module $Module -CheckId $CheckId -Status 'PASS' -Evidence "Mock $FileName $Arguments" -Interpretation 'Mock native integrity check passed.' -Recommendation 'None.' -Source 'mock' | Out-Null
    }
    # Provides long localized ping output and ARP-like output without creating a child process.
    $script:WdsMockPingOutput = ((1..10 | ForEach-Object { "Resposta de 192.168.50.1: bytes=32 tempo=2ms TTL=64 repeticao $_ para ultrapassar o limite de exibicao" }) -join "`r`n") + "`r`n`r`nEstatísticas do Ping para 192.168.50.1:`r`n    Pacotes: Enviados = 10, Recebidos = 10, Perdidos = 0 (0% de perda),`r`nAproximar um número redondo de vezes em milissegundos:`r`n    Mínimo = 2ms, Máximo = 8ms, Média = 3ms"
    function Invoke-WdProcess {
        param([string]$FilePath, [string]$Arguments, [int]$TimeoutSeconds = 60)
        if ($FilePath -match '(?i)ping\.exe$') {
            return @{ StdOut = $script:WdsMockPingOutput; StdErr = ''; ExitCode = 0; TimedOut = $false; Error = $null }
        }
        return @{ StdOut = '192.168.50.1 aa-bb-cc-dd-ee-ff dynamic'; StdErr = ''; ExitCode = 0; TimedOut = $false; Error = $null }
    }
    # Verifies that a truncated display still uses final ping statistics for the diagnostic status.
    $longPing = Invoke-WdPing -Target '192.168.50.1' -Count 10
    Assert-Equal 'long-ping-loss-is-read-after-display-limit' $longPing.Loss 0
    Assert-Equal 'long-ping-average-is-read-after-display-limit' $longPing.Average 3
    Assert-True 'long-ping-display-is-limited' ($longPing.Text -match '\[truncated\]')
    Reset-WdRun
    Add-WdPingResult -Module 'Network Diagnostics' -CheckId 'NET_STABILITY' -Target '192.168.50.1' -Count 10 -Purpose 'test stability' | Out-Null
    Assert-ResultStatus 'long-ping-stability-is-approved' 'Network Diagnostics' 'NET_STABILITY' 'PASS'
    $script:WdsMockPingOutput = ((1..10 | ForEach-Object { "Reply from 192.168.50.1: bytes=32 time=4ms TTL=64 reply $_ added to exceed the display limit" }) -join "`r`n") + "`r`n`r`nPing statistics for 192.168.50.1:`r`n    Packets: Sent = 10, Received = 10, Lost = 0 (0% loss),`r`nApproximate round trip times in milli-seconds:`r`n    Minimum = 2ms, Maximum = 8ms, Average = 4ms"
    $longEnglishPing = Invoke-WdPing -Target '192.168.50.1' -Count 10
    Assert-Equal 'long-english-ping-loss-is-read-after-display-limit' $longEnglishPing.Loss 0
    Assert-Equal 'long-english-ping-average-is-read-after-display-limit' $longEnglishPing.Average 4
    Assert-True 'long-english-ping-display-is-limited' ($longEnglishPing.Text -match '\[truncated\]')
    Reset-WdRun
    Add-WdPingResult -Module 'Network Diagnostics' -CheckId 'NET_STABILITY' -Target '192.168.50.1' -Count 10 -Purpose 'test stability' | Out-Null
    Assert-ResultStatus 'long-english-ping-stability-is-approved' 'Network Diagnostics' 'NET_STABILITY' 'PASS'
    # Returns a successful, zero-loss ping result without sending ICMP traffic.
    function Invoke-WdPing {
        param([string]$Target, [int]$Count = 4)
        return @{ Error = $null; Loss = 0; Average = 5; Text = 'Mock ping response'; TimedOut = $false }
    }
    # Reports a reachable TCP endpoint without opening a socket.
    function Test-WdTcpPort { param([string]$Target, [int]$Port, [int]$TimeoutMs = 5000) return $true }
    # Controls DNS resolution so the network module can exercise its DNS-failure branch.
    function Resolve-WdHostAddresses {
        param([string]$Name)
        if ($script:WdsMockNoHttpsResolution) { return @() }
        return @([System.Net.IPAddress]::Parse('203.0.113.10'))
    }
    # Supplies a validated LAN target without prompting the test operator.
    function Read-WdLanTarget { param($Snapshot) return @{ Target = '192.168.50.20'; Mode = 'Manual' } }
    # Creates successful event-query results without reading Windows Event Log.
    function Add-WdEventResult {
        param([string]$Module, [string]$CheckId, [string]$ProviderName, [string]$LogName = 'System', [int]$Id = 0, [string]$Subject)
        New-WdResult -Module $Module -CheckId $CheckId -Status 'PASS' -Evidence "Mock event query: $ProviderName" -Interpretation 'No mocked event issue was found.' -Recommendation 'None.' -Source 'mock event' | Out-Null
    }
    # Supplies a known Memory Diagnostics event and empty results for unrelated event queries.
    function Get-WdEvents {
        param([string]$LogName, [string]$ProviderName, $StartTime, [int[]]$Id = @(0), [int]$MaxEvents = 100, $EndTime)
        if ($ProviderName -eq 'Microsoft-Windows-MemoryDiagnostics-Results') {
            return @{ Records = @(@{ Time = [datetime]'2026-12-16T08:00:00'; Id = 1201; Provider = $ProviderName; Message = 'Mock memory test completed without errors.' }); Error = $null; Source = 'mock event'; Empty = $false }
        }
        return @{ Records = @(); Error = $null; Source = 'mock event'; Empty = $true }
    }
    # Provides a small, deterministic WMI/CIM inventory for all module scenarios.
    function Get-WdWmi {
        param([string]$ClassName, [string]$Namespace = 'root\cimv2', [string]$Filter = '')
        switch ($ClassName) {
            'Win32_PnPEntity' {
                $items = @([pscustomobject]@{ Name = 'Mock device'; Description = 'Mock device'; DeviceID = 'MOCK\\DEVICE'; Status = 'OK'; ConfigManagerErrorCode = 0 })
                if ($script:WdsMockDeviceFailure) { $items += [pscustomobject]@{ Name = 'Mock failed device'; Description = 'Mock failed device'; DeviceID = 'MOCK\\FAILED'; Status = 'Error'; ConfigManagerErrorCode = 28 } }
                return @{ Items = $items; Error = $null; Source = 'mock WMI' }
            }
            'Win32_PnPSignedDriver' { return @{ Items = @([pscustomobject]@{ IsSigned = $true; DeviceName = 'Mock device'; FriendlyName = 'Mock device'; DriverVersion = '1.0'; Signer = 'Mock signer' }); Error = $null; Source = 'mock WMI' } }
            'Win32_DiskDrive' { return @{ Items = @([pscustomobject]@{ Model = 'Mock disk'; InterfaceType = 'NVMe'; Size = 268435456000; Status = 'OK' }); Error = $null; Source = 'mock WMI' } }
            'Win32_LogicalDisk' { return @{ Items = @([pscustomobject]@{ DeviceID = 'C:'; FileSystem = 'NTFS'; FreeSpace = 214748364800; Size = 268435456000 }); Error = $null; Source = 'mock WMI' } }
            'MSFT_PhysicalDisk' { return @{ Items = @([pscustomobject]@{ FriendlyName = 'Mock disk'; HealthStatus = 'Healthy'; MediaType = 'SSD' }); Error = $null; Source = 'mock WMI' } }
            'Win32_ComputerSystem' { return @{ Items = @([pscustomobject]@{ TotalPhysicalMemory = 8589934592; Manufacturer = 'WDS'; Model = 'Mock model' }); Error = $null; Source = 'mock WMI' } }
            'Win32_PhysicalMemory' { return @{ Items = @([pscustomobject]@{ DeviceLocator = 'DIMM 0'; BankLabel = 'Bank 0'; Capacity = 8589934592; Speed = 3200; Manufacturer = 'WDS' }); Error = $null; Source = 'mock WMI' } }
            'Win32_OperatingSystem' { return @{ Items = @([pscustomobject]@{ LastBootUpTime = [datetime]'2026-12-16T07:30:00' }); Error = $null; Source = 'mock WMI' } }
            'Win32_Processor' { return @{ Items = @([pscustomobject]@{ Name = 'Mock CPU'; NumberOfCores = 4; NumberOfLogicalProcessors = 8 }); Error = $null; Source = 'mock WMI' } }
            'Win32_BIOS' { return @{ Items = @([pscustomobject]@{ Manufacturer = 'WDS'; SMBIOSBIOSVersion = '1.0' }); Error = $null; Source = 'mock WMI' } }
            default { return @{ Items = @(); Error = $null; Source = 'mock WMI' } }
        }
    }
    # Provides read-only Registry values from a hashtable rather than the host Registry.
    function Get-WdRegistryValue {
        param([string]$Hive, [string]$Path, [string]$Name)
        $values = @{
            ProductName = 'Windows Test Edition'; CurrentBuild = '22631'; PendingFileRenameOperations = $null
            BootExecute = @('autocheck autochk *'); PagingFiles = @('C:\\pagefile.sys'); CrashDumpEnabled = 3
            ProxyEnable = 0; ProxyServer = ''
        }
        if ($values.ContainsKey($Name)) { return @{ Found = $true; Value = $values[$Name]; Error = $null } }
        return @{ Found = $false; Value = $null; Error = $null }
    }
    # Reports known pending-reboot keys as absent without opening the Registry.
    function Test-WdRegistryKey { param([string]$Hive, [string]$Path) return $false }
    $script:WdsMockAcl = New-Object psobject
    $script:WdsMockAcl | Add-Member -MemberType ScriptMethod -Name GetOwner -Value { param($Type) return 'WDS\\TestOwner' }
    $script:WdsMockRegistryKey = New-Object psobject
    $script:WdsMockRegistryKey | Add-Member -MemberType ScriptMethod -Name GetAccessControl -Value { return $script:WdsMockAcl }
    $script:WdsMockRegistryKey | Add-Member -MemberType ScriptMethod -Name Close -Value { }
    $script:WdsMockRegistryRootKey = New-Object psobject
    $script:WdsMockRegistryRootKey | Add-Member -MemberType ScriptMethod -Name OpenSubKey -Value { param($Path) return $script:WdsMockRegistryKey }
    # Returns the mock Registry root used by the ACL inspection path.
    function Get-WdRegistryRoot { param([string]$Hive) return @{ Key = $script:WdsMockRegistryRootKey; Close = $false } }
    $script:WdsMockNetSnapshot = @{
        Error = $null; Source = 'mock network'; Adapters = @(@{
            Name = 'Mock Ethernet'; Description = 'Mock Ethernet'; Mac = '00-11-22-33-44-55'; Link = 'Connected'; IpEnabled = $true
            Addresses = @('192.168.50.10'); Subnets = @('255.255.255.0'); Gateways = @('192.168.50.1'); DnsServers = @('192.168.50.1')
            Dhcp = $true; Apipa = $false; Routable = $true
        })
    }
    # Returns one stable adapter snapshot so every network section shares the same fixture.
    function Get-WdNetworkSnapshot { return $script:WdsMockNetSnapshot }

    # Stage 5: execute each public module with its fixtures and assert its contract and key outcomes.
    Reset-WdRun
    $script:WdEnv.IsAdmin = $true
    Invoke-SystemIntegrity | Out-Null
    Assert-ModuleContract 'integrity-admin' 'System Integrity'
    Assert-ResultStatus 'integrity-sfc' 'System Integrity' 'SFC_VERIFYONLY' 'PASS'
    Assert-ResultStatus 'integrity-dism-scan' 'System Integrity' 'DISM_SCANHEALTH' 'PASS'

    Reset-WdRun
    $script:WdEnv.IsAdmin = $false
    Invoke-SystemIntegrity | Out-Null
    Assert-ModuleContract 'integrity-standard-user' 'System Integrity'
    Assert-ResultStatus 'integrity-standard-user-sfc' 'System Integrity' 'SFC_VERIFYONLY' 'SKIPPED'
    $script:WdEnv.IsAdmin = $true

    Reset-WdRun
    Invoke-RegistryInspector | Out-Null
    Assert-ModuleContract 'registry' 'Registry Inspector'
    Assert-ResultStatus 'registry-identity' 'Registry Inspector' 'REG_WINDOWS_VERSION' 'PASS'
    Assert-ResultStatus 'registry-reboot' 'Registry Inspector' 'REG_REBOOT_PENDING' 'PASS'

    Reset-WdRun
    Invoke-EventAnalyzer | Out-Null
    Assert-ModuleContract 'events' 'Event Analyzer'
    Assert-Equal 'events-check-count' @($script:WdResults | Where-Object { $_.module -eq 'Event Analyzer' -and -not $_.is_prerequisite }).Count 5
    Assert-ResultStatus 'events-application' 'Event Analyzer' 'EVENT_APPLICATION' 'PASS'

    Reset-WdRun
    $script:WdsMockDeviceFailure = $true
    Invoke-DriverInspector | Out-Null
    Assert-ModuleContract 'drivers' 'Driver & Device Inspector'
    Assert-ResultStatus 'drivers-device-failure' 'Driver & Device Inspector' 'DEVICE_DRIVER_STATUS' 'FAIL'
    Assert-ResultStatus 'drivers-setupapi' 'Driver & Device Inspector' 'SETUPAPI_LOG' 'PASS'
    $script:WdsMockDeviceFailure = $false

    Reset-WdRun
    Invoke-StorageInspector | Out-Null
    Assert-ModuleContract 'storage' 'Storage Inspector'
    Assert-ResultStatus 'storage-inventory' 'Storage Inspector' 'STORAGE_INVENTORY' 'PASS'
    Assert-ResultStatus 'storage-capacity' 'Storage Inspector' 'STORAGE_CAPACITY' 'PASS'
    Assert-ResultStatus 'storage-health' 'Storage Inspector' 'STORAGE_HEALTH' 'PASS'

    Reset-WdRun
    Invoke-NetworkDiagnostics -Section 'All' | Out-Null
    Assert-ModuleContract 'network' 'Network Diagnostics'
    Assert-Equal 'network-check-count' @($script:WdResults | Where-Object { $_.module -eq 'Network Diagnostics' -and -not $_.is_prerequisite }).Count 9
    Assert-ResultStatus 'network-adapter' 'Network Diagnostics' 'NET_ADAPTER' 'PASS'
    Assert-ResultStatus 'network-dns-failure-classification' 'Network Diagnostics' 'NET_DNS' 'FAIL'
    Assert-ResultStatus 'network-https-without-dns' 'Network Diagnostics' 'NET_HTTPS' 'SKIPPED'

    Reset-WdRun
    Invoke-MemoryInspector -OfferMemoryDiagnostic $false | Out-Null
    Assert-ModuleContract 'memory' 'Memory Inspector'
    Assert-ResultStatus 'memory-capacity' 'Memory Inspector' 'MEMORY_CAPACITY' 'PASS'
    Assert-ResultStatus 'memory-history' 'Memory Inspector' 'MEMORY_PRIOR_TEST' 'PASS'
    Assert-ResultStatus 'memory-live-offer-not-requested' 'Memory Inspector' 'MEMORY_LIVE_TEST' 'SKIPPED'

    Reset-WdRun
    Invoke-SystemConfiguration | Out-Null
    Assert-ModuleContract 'system-configuration' 'System Configuration'
    Assert-ResultStatus 'system-configuration-os' 'System Configuration' 'SYS_OS_IDENTITY' 'PASS'
    Assert-ResultStatus 'system-configuration-hardware' 'System Configuration' 'SYS_HARDWARE' 'PASS'
    Assert-ResultStatus 'system-configuration-privileges' 'System Configuration' 'SYS_PRIVILEGES' 'PASS'
}
catch {
    # Converts an unhandled test infrastructure exception into a normal test failure.
    Add-TestFailure "Unexpected test error: $($_.Exception.Message)"
}
finally {
    # Restore global state before removing the generated fixture directory.
    if ($null -ne $originalWdRoot) { $script:WdRoot = $originalWdRoot }
    if ($null -ne $originalSystemRoot) { $env:SystemRoot = $originalSystemRoot }
    if ($temporaryRoot -and (Test-Path -LiteralPath $temporaryRoot)) {
        $resolvedTemporaryRoot = (Resolve-Path -LiteralPath $temporaryRoot).Path
        $temporaryBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
        if ($resolvedTemporaryRoot.StartsWith($temporaryBase, [StringComparison]::OrdinalIgnoreCase)) {
            Remove-Item -LiteralPath $resolvedTemporaryRoot -Recurse -Force
        }
        else {
            Add-TestFailure "Refusing to remove an unexpected path: $resolvedTemporaryRoot"
        }
    }
}

# Stage 6: present all accumulated failures and make the process exit code CI-friendly.
if ($failures.Count -gt 0) {
    Write-Host "FAILURES: $($failures.Count)"
    $failures | ForEach-Object { Write-Host $_ }
    exit 1
}

Write-Host "TESTS PASSED ($assertionCount assertions)"
exit 0
