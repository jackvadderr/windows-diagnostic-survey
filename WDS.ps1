<#
.SYNOPSIS
    Runs Windows Diagnostic Survey (WDS), an interactive and non-destructive Windows diagnostic tool.

.DESCRIPTION
    WDS verifies the environment before showing the menu and runs independent modules for system
    integrity, Registry, events, devices, storage, network, memory, and system configuration.
    Each check records evidence, interpretation, impact, and a recommendation; prerequisites are
    recorded separately and never count as approval.

    The script does not apply repairs, alter the Registry, or change network configuration. The
    only native processes it can start are sfc.exe, DISM.exe, ping.exe, arp.exe, and mdsched.exe
    after explicit confirmation. Memory diagnostics may offer a restart through the Windows dialog;
    the decision always remains with the user.

.EXAMPLE
    .\WDS.ps1

    Starts the WDS interactive interface.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\WDS.ps1

    Starts WDS in an isolated Windows PowerShell session.

.NOTES
    Compatible with Windows PowerShell 5.1 and PowerShell 7 on Windows.
    WDS persists UTF-8 .txt reports only in the reports directory.
    When the file is dot-sourced, its functions are available without opening the menu.
#>
# Single-file CLI. Gathers evidence, classifies results, and exports reports on demand.
# Presentation baseline: Windows PowerShell 5.1 / PowerShell 7.
# Does not apply automatic repairs or alter persistent configuration.
#
# Allowed child processes: sfc.exe /verifyonly, DISM /CheckHealth, DISM /ScanHealth,
# ping.exe, and arp.exe. A LAN target is accepted only after IPv4 validation.

$script:WdResults = New-Object System.Collections.ArrayList
$script:WdMode = "Interactive"
$script:WdStarted = Get-Date
$script:WdExecutionId = "WDS-UNINITIALIZED"
$script:WdEventPeriod = '7 days'
$script:WdEventStart = $null
$script:WdEventEnd = $null
$script:WdNetSnapshot = $null
$script:WdEnv = $null
$script:WdStartup = $null
$script:WdRule = "=" * 72
$script:WdNoColor = $false
$script:WdShowProgress = $false
$script:WdScope = "Interativo"
$script:WdLastLogPath = $null
$script:WdModuleTimings = @{}
$script:WdRoot = $null
# A script executed via Invoke-Expression may not have a file path.
$wdScriptPath = [string]$MyInvocation.MyCommand.Path
if ($wdScriptPath) {
    $script:WdRoot = Split-Path -Parent $wdScriptPath
}
if (-not $script:WdRoot) {
    $script:WdRoot = (Get-Location).Path
}

$script:WdFailDeviceCodes = @{
    "10" = "The device cannot start."
    "12" = "The device cannot find enough free resources."
    "18" = "The drivers for this device must be reinstalled."
    "19" = "The Registry configuration is incomplete or damaged."
    "28" = "No driver is installed for this device."
    "31" = "The device is not working properly because Windows cannot load the required drivers."
    "43" = "Windows stopped this device because it reported problems."
}
$script:WdWarnDeviceCodes = @{
    "14" = "The device requires a restart to work properly."
    "22" = "The device is disabled."
    "29" = "The device is disabled because firmware did not provide the required resources."
}

# Validates a decimal unicast IPv4 address; unspecified and broadcast addresses are rejected.
function Test-WdIPv4 {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return $false }
    $pattern = '^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)){3}$'
    if ($Value -notmatch $pattern) { return $false }
    if ($Value -eq "0.0.0.0") { return $false }
    if ($Value -eq "255.255.255.255") { return $false }
    return $true
}

# Reports whether the IPv4 address belongs to the APIPA 169.254.0.0/16 range.
function Test-WdApipaAddress {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return $false }
    return $Value -match '^169\.254\.'
}

# Converts a free-space percentage into the FAIL, WARN, or PASS classification used by storage diagnostics.
function Get-WdFreeSpaceAssessment {
    param([double]$FreePercent)
    if ($FreePercent -lt 5) { return "FAIL" }
    if ($FreePercent -lt 15) { return "WARN" }
    return "PASS"
}

# Determines the worst applicable state in a result collection while preserving diagnostic priority.
function Get-WdRollupStatus {
    param($Statuses)
    $values = @($Statuses | Where-Object { $_ })
    if ($values -contains 'FAIL') { return 'FAIL' }
    if ($values -contains 'WARN') { return 'WARN' }
    if ($values -contains 'COLLECTION_ERROR') { return 'COLLECTION_ERROR' }
    if ($values -contains 'INCONCLUSIVE') { return 'INCONCLUSIVE' }
    if ($values -contains 'SKIPPED') {
        if ($values -contains 'PASS') { return 'INCONCLUSIVE' }
        return 'SKIPPED'
    }
    if ($values -contains 'PASS') { return 'PASS' }
    if ($values -contains 'NOT_APPLICABLE') { return 'NOT_APPLICABLE' }
    return 'INCONCLUSIVE'
}

# Classifies selected-event presence: no records is PASS; records found require attention.
function Get-WdEventAssessment {
    param([int]$Count)
    if ($Count -le 0) { return "PASS" }
    return "WARN"
}

# Distinguishes DNS failure from general network unavailability through resolution and IP connectivity.
function Get-WdDnsAssessment {
    param([bool]$Resolved, [bool]$IpReachable, [int]$FailedCount = 0)
    if ($Resolved -and $FailedCount -gt 0) { return "WARN" }
    if ($Resolved) { return "PASS" }
    if ($IpReachable) { return "FAIL" }
    return "INCONCLUSIVE"
}

# Interprets localized SFC /verifyonly output without inferring health from the exit code alone.
function Get-WdSfcAssessment {
    param([string]$Text, $ExitCode, [bool]$TimedOut, [string]$StartError)
    if ($StartError) {
        return @{
            Status = "COLLECTION_ERROR"
            Interpretation = "sfc.exe could not be started; file integrity was not evaluated."
        }
    }
    if ($TimedOut) {
        return @{
            Status = "INCONCLUSIVE"
            Interpretation = "SFC /verifyonly did not finish within the time limit; no integrity result is available."
        }
    }
    $sample = [string]$Text
    if ($sample -match '(?i)did not find any integrity violations|n[aã]o encontrou (nenhuma )?viola|no encontr[oó] ninguna infracci') {
        return @{
            Status = "PASS"
            Interpretation = "Windows Resource Protection found no integrity violations. Drivers, disks, and memory are not examined by this test."
        }
    }
    if ($sample -match '(?i)unable to fix|n[aã]o conseguiu corrigir|found corrupt files|encontrou arquivos corrompidos|found integrity violations|encontrou viola|Cannot repair member file') {
        return @{
            Status = "FAIL"
            Interpretation = "Windows Resource Protection reported integrity violations. No files were repaired."
        }
    }
    if ($sample -match '(?i)could not perform|could not start|could not complete|n[aã]o p[oô]de|hay una reparaci[oó]n') {
        return @{
            Status = "INCONCLUSIVE"
            Interpretation = "SFC reported that it could not complete the verification."
        }
    }
    return @{
        Status = "INCONCLUSIVE"
        Interpretation = "SFC output does not match a known integrity message. The exit code alone does not determine the diagnosis."
    }
}

# Interprets DISM CheckHealth/ScanHealth output while preserving the distinction between failure and unavailability.
function Get-WdDismAssessment {
    param([string]$Text, $ExitCode, [bool]$TimedOut, [string]$StartError)
    if ($StartError) {
        return @{
            Status = "COLLECTION_ERROR"
            Interpretation = "DISM could not be started; the component store was not evaluated."
        }
    }
    if ($TimedOut) {
        return @{
            Status = "INCONCLUSIVE"
            Interpretation = "DISM did not finish within the time limit; no component-store result is available."
        }
    }
    $sample = [string]$Text
    $codeText = [string]$ExitCode
    if ($codeText -eq "87" -or $sample -match '(?i)Error:\s*87|cleanup-image option is unknown|not recognized') {
        return @{
            Status = "SKIPPED"
            Interpretation = "This Windows edition does not provide the requested DISM verification option."
        }
    }
    if ($sample -match '(?i)No component store corruption detected|Nenhuma corrup') {
        return @{
            Status = "PASS"
            Interpretation = "DISM reported no corruption in the component store. No repair was run."
        }
    }
    if ($sample -match '(?i)component store is repairable|component store is corrupted|reposit[oó]rio de componentes (pode ser reparado|est[aá] corrompido)') {
        return @{
            Status = "FAIL"
            Interpretation = "DISM reported component-store corruption. RestoreHealth was not run."
        }
    }
    return @{
        Status = "INCONCLUSIVE"
        Interpretation = "DISM output does not match a known component-store health message. Command completion does not prove integrity."
    }
}

# Limits long evidence for display without altering the complete evidence used by the technical report.
function Limit-WdText {
    param([string]$Text, [int]$Max = 1200)
    if ($null -eq $Text) { return "" }
    $clean = $Text.Trim()
    if ($clean.Length -le $Max) { return $clean }
    return $clean.Substring(0, $Max) + "`n...[truncated]"
}

# Formats a TimeSpan as minutes and seconds for screens and reports.
function Format-WdDuration {
    param($Span)
    $total = 0
    if ($Span) { $total = [int][Math]::Floor($Span.TotalSeconds) }
    if ($total -lt 0) { $total = 0 }
    $minutes = [int][Math]::Floor($total / 60)
    $seconds = $total % 60
    return ("{0:00}m {1:00}s" -f $minutes, $seconds)
}

# Formats a byte value into a readable unit and preserves "unknown" when collection returned no value.
function Format-WdBytes {
    param($Bytes)
    if ($null -eq $Bytes -or [string]$Bytes -eq "") { return "unknown" }
    $size = [double]$Bytes
    if ($size -ge 1GB) { return ("{0:N2} GB" -f ($size / 1GB)) }
    if ($size -ge 1MB) { return ("{0:N2} MB" -f ($size / 1MB)) }
    return ("{0:N0} bytes" -f $size)
}

# Escapes text for the legacy JSON serializer; it is not used to persist reports, which are TXT only.
function ConvertTo-WdJsonString {
    param([string]$Text)
    if ($null -eq $Text) { $Text = "" }
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append('"')
    foreach ($char in $Text.ToCharArray()) {
        $code = [int]$char
        switch ($code) {
            34 { [void]$builder.Append('\"'); continue }
            92 { [void]$builder.Append('\\'); continue }
            8 { [void]$builder.Append('\b'); continue }
            12 { [void]$builder.Append('\f'); continue }
            10 { [void]$builder.Append('\n'); continue }
            13 { [void]$builder.Append('\r'); continue }
            9 { [void]$builder.Append('\t'); continue }
            default {
                if ($code -lt 32) {
                    [void]$builder.Append(('\u{0:x4}' -f $code))
                }
                else {
                    [void]$builder.Append($char)
                }
            }
        }
    }
    [void]$builder.Append('"')
    return $builder.ToString()
}

# Encodes text for the legacy HTML formatter; the current interface and persistence use TXT only.
function ConvertTo-WdHtmlText {
    param([string]$Text)
    if ($null -eq $Text) { return "" }
    $encoded = $Text.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;')
    return $encoded.Replace("`r`n", "`n").Replace("`n", "<br>")
}

<#
.SYNOPSIS
    Creates and registers a result in the WDS internal contract.

.DESCRIPTION
    Every diagnostic must use this function. In addition to supplied data, it associates a title,
    objective, severity, and impact with the check identifier. MODULE_PREREQUISITES is marked as
    a prerequisite and is excluded from diagnostic counts.

.OUTPUTS
    Hashtable containing module, check_id, status, evidence, interpretation, recommendation, source,
    timestamp, title, objective, severity, impact, duration_ms e is_prerequisite.
#>
function New-WdResult {
    param(
        [string]$Module,
        [string]$CheckId,
        [string]$Status,
        [string]$Evidence,
        [string]$Interpretation,
        [string]$Recommendation,
        [string]$Source,
        $DurationMs = $null
    )
    $allowed = @{
        PASS = $true
        WARN = $true
        FAIL = $true
        SKIPPED = $true
        INCONCLUSIVE = $true
        COLLECTION_ERROR = $true
        NOT_APPLICABLE = $true
    }
    if (-not $allowed.ContainsKey($Status)) {
        throw "Unknown diagnostic status: $Status"
    }
    if ([string]::IsNullOrEmpty($Recommendation)) {
        $Recommendation = "Review the evidence before changing the system. No repair was applied."
    }
    $item = @{
        module = $Module
        check_id = $CheckId
        status = $Status
        evidence = [string]$Evidence
        interpretation = [string]$Interpretation
        recommendation = $Recommendation
        source = [string]$Source
        timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        title = (Get-WdCheckDisplayName $CheckId)
        objective = (Get-WdObjective $CheckId)
        severity = (Get-WdSeverity $Status)
        impact = (Get-WdImpact $Status)
        duration_ms = $DurationMs
        is_prerequisite = ($CheckId -eq 'MODULE_PREREQUISITES')
    }
    [void]$script:WdResults.Add($item)
    if ($script:WdShowProgress) {
        $label = Get-WdStatusLabel $Status
        $checkTitle = Get-WdCheckDisplayName $CheckId
        if ($CheckId -eq 'MODULE_PREREQUISITES') { $checkTitle += ' (not included in diagnostic counts)' }
        Write-WdLine "[$label] $checkTitle" (Get-WdStatusColor $Status) 2
    }
    return $item
}

# Resets only in-memory state for a new run while preserving session settings.
function Reset-WdRun {
    $script:WdResults = New-Object System.Collections.ArrayList
    $script:WdStarted = Get-Date
    $script:WdExecutionId = "WDS-" + (Get-Date).ToString("yyyyMMdd-HHmmssfff")
    $script:WdNetSnapshot = $null
    $script:WdModuleTimings = @{}
    $script:WdLastLogPath = $null
    Set-WdEventPeriod -Period '7 days' -EndTime $script:WdStarted
}

# Counts statuses for the current run, excluding prerequisites from diagnostic totals.
function Get-WdStatusCounts {
    $counts = @{
        PASS = 0
        WARN = 0
        FAIL = 0
        SKIPPED = 0
        INCONCLUSIVE = 0
        COLLECTION_ERROR = 0
        NOT_APPLICABLE = 0
    }
    if ($null -eq $script:WdResults) { return $counts }
    foreach ($item in @(Get-WdDiagnosticItems $script:WdResults)) {
        $status = [string]$item.status
        if ($counts.ContainsKey($status)) {
            $counts[$status] = [int]$counts[$status] + 1
        }
    }
    return $counts
}

# Counts statuses from an arbitrary result list for a module or screen summary.
function Get-WdStatusCountsForResults {
    param($Results)
    $counts = @{
        PASS = 0
        WARN = 0
        FAIL = 0
        SKIPPED = 0
        INCONCLUSIVE = 0
        COLLECTION_ERROR = 0
        NOT_APPLICABLE = 0
    }
    foreach ($item in @(Get-WdDiagnosticItems $Results)) {
        $status = [string]$item.status
        if ($counts.ContainsKey($status)) {
            $counts[$status] = [int]$counts[$status] + 1
        }
    }
    return $counts
}

# Translates internal status codes into user-facing English labels.
function Get-WdStatusLabel {
    param([string]$Status)
    switch ($Status) {
        "PASS" { return "Passed" }
        "WARN" { return "Warning" }
        "FAIL" { return "Failed" }
        "SKIPPED" { return "Not run" }
        "INCONCLUSIVE" { return "Inconclusive" }
        "COLLECTION_ERROR" { return "Collection error" }
        "NOT_APPLICABLE" { return "Not applicable" }
        default { return $Status }
    }
}

# Translates internal module names into consistent interface and report names.
function Get-WdModuleDisplayName {
    param([string]$Name)
    $labels = @{
        "System Integrity" = "System integrity"
        "Registry Inspector" = "Windows Registry"
        "Event Analyzer" = "Event analyzer"
        "Driver & Device Inspector" = "Drivers and devices"
        "Storage Inspector" = "Storage"
        "Network Diagnostics" = "Network diagnostics"
        "Memory Inspector" = "Memory"
        "System Configuration" = "System configuration"
        "WDS" = "WDS execution"
    }
    if ($labels.ContainsKey($Name)) { return [string]$labels[$Name] }
    return $Name
}

# Translates check identifiers into readable titles while retaining the identifier in the detailed report.
function Get-WdCheckDisplayName {
    param([string]$CheckId)
    $labels = @{
        "MODULE_PREREQUISITES" = "Module prerequisite check"
        "MODULE_EXECUTION" = "Module execution"
        "MODULE_EMPTY" = "Module result"
        "SFC_VERIFYONLY" = "System file check (SFC)"
        "DISM_CHECKHEALTH" = "Quick image check (DISM)"
        "DISM_SCANHEALTH" = "Full image check (DISM)"
        "MEMORY_LIVE_TEST" = "Windows Memory Diagnostic"
        "MEMORY_PRIOR_TEST" = "Previous memory-diagnostic result"
        "MEMORY_CAPACITY" = "Installed memory capacity check"
        "MEMORY_MODULES" = "Memory-module inventory"
        "MEMORY_WHEA" = "Hardware-error record check (WHEA)"
        "SYS_OS_IDENTITY" = "Windows identification"
        "SYS_POWERSHELL" = "PowerShell environment check"
        "SYS_HARDWARE" = "Hardware inventory"
        "SYS_PRIVILEGES" = "Execution privilege check"
        "SYS_CAPABILITIES" = "Available capability check"
        "NET_ADAPTER" = "Network-adapter inspection"
        "NET_IP_CONFIGURATION" = "IP-configuration check"
        "NET_ARP" = "Network-neighbor inspection (ARP)"
        "NET_GATEWAY" = "Gateway connectivity"
        "NET_LAN" = "Local-network connectivity"
        "NET_EXTERNAL_IP" = "External IP connectivity"
        "NET_DNS" = "Name resolution (DNS)"
        "NET_HTTPS" = "HTTPS connectivity"
        "NET_STABILITY" = "Connection stability"
        "REG_WINDOWS_VERSION" = "Windows identification in the Registry"
        "REG_REBOOT_PENDING" = "Pending-restart check"
        "REG_BOOT_EXECUTE" = "Startup-check configuration inspection"
        "REG_PAGEFILE" = "Page-file configuration check"
        "REG_CRASH_CONTROL" = "Memory-dump configuration check"
        "REG_PROXY" = "Proxy configuration check"
        "REG_KEY_PERMISSIONS" = "Registry-key permission check"
        "EVENT_SERVICE_CONTROL" = "Service Control Manager error-event check"
        "EVENT_DISK" = "Disk-error event check"
        "EVENT_WHEA" = "Hardware-error record check (WHEA)"
        "EVENT_KERNEL_POWER" = "Unexpected shutdown check (Kernel-Power 41)"
        "EVENT_APPLICATION" = "Application-failure record check"
        "DEVICE_ENUMERATION" = "Device inventory"
        "DEVICE_OTHER_CODES" = "Other device-error code check"
        "DRIVER_SIGNATURE" = "Driver-signature inspection"
        "SETUPAPI_LOG" = "Device-installation log check"
        "STORAGE_INVENTORY" = "Drive inventory"
        "STORAGE_CAPACITY" = "Available drive-space check"
        "STORAGE_HEALTH" = "Reported drive-health check"
        "STORAGE_DISK_EVENTS" = "Drive-related event check"
    }
    if ($labels.ContainsKey($CheckId)) { return [string]$labels[$CheckId] }
    if ($CheckId -match '^DEVICE_DRIVER_STATUS') { return "Driver and device error-code check" }
    return (($CheckId -replace "_", " ").ToLowerInvariant())
}

# Selects all module results retained in a report object.
function Get-WdReportModuleItems {
    param($Report, [string]$ModuleName)
    $items = New-Object System.Collections.ArrayList
    foreach ($item in @($Report.results)) {
        if ([string]$item.module -eq $ModuleName) {
            [void]$items.Add($item)
        }
    }
    return @($items.ToArray())
}

# Converts status counts into a compact line for module summaries.
function Format-WdStatusCounts {
    param($Counts)
    $parts = New-Object System.Collections.ArrayList
    foreach ($key in @("PASS", "WARN", "FAIL", "SKIPPED", "INCONCLUSIVE", "COLLECTION_ERROR", "NOT_APPLICABLE")) {
        $count = [int]$Counts[$key]
        if ($count -gt 0) {
            [void]$parts.Add("$(Get-WdStatusLabel $key): $count")
        }
    }
    if ($parts.Count -eq 0) { return "No checks recorded" }
    return ($parts -join " | ")
}

# Returns modules present in the run in the order they should be displayed to the user.
function Get-WdOrderedModules {
    $names = New-Object System.Collections.ArrayList
    $seen = @{}
    if ($null -eq $script:WdResults) { return @() }
    foreach ($item in $script:WdResults) {
        $name = [string]$item.module
        if (-not $seen.ContainsKey($name)) {
            $seen[$name] = $true
            [void]$names.Add($name)
        }
    }
    return @($names.ToArray())
}

# Produces human-readable conclusions based on recorded failures, warnings, and limitations.
function Get-WdConclusionLines {
    $lines = New-Object System.Collections.ArrayList
    $failShown = 0
    $warnShown = 0
    foreach ($item in @(Get-WdDiagnosticItems $script:WdResults)) {
        if ([string]$item.status -eq "FAIL") {
            $failShown++
            if ($failShown -le 8) { [void]$lines.Add([string]$item.interpretation) }
        }
    }
    foreach ($item in @(Get-WdDiagnosticItems $script:WdResults)) {
        if ([string]$item.status -eq "WARN") {
            $warnShown++
            if ($warnShown -le 6) { [void]$lines.Add([string]$item.interpretation) }
        }
    }
    $counts = Get-WdStatusCounts
    if ([int]$counts.INCONCLUSIVE -gt 0) {
        [void]$lines.Add("Inconclusive checks: $($counts.INCONCLUSIVE). Available evidence was insufficient to conclude these items.")
    }
    if ([int]$counts.SKIPPED -gt 0) {
        [void]$lines.Add("Checks not run: $($counts.SKIPPED). A dependency, privilege, or operational choice prevented execution.")
    }
    if ([int]$counts.COLLECTION_ERROR -gt 0) {
        [void]$lines.Add("Collection errors: $($counts.COLLECTION_ERROR). These items indicate an access or tool failure, not a conclusion about system health.")
    }
    if ($failShown -eq 0 -and $warnShown -eq 0) {
        [void]$lines.Add("No confirmed issue was identified in completed checks.")
    }
    [void]$lines.Add("WDS did not apply any automatic repair.")
    return @($lines.ToArray())
}

# Builds the short Windows-and-architecture label from the detected environment.
function Format-WdOsLabel {
    $caption = ""
    $arch = ""
    if ($script:WdEnv) {
        $caption = [string]$script:WdEnv.CaptionRaw
        $arch = [string]$script:WdEnv.Architecture
    }
    $caption = $caption -replace '^Microsoft\s+', ''
    if (-not $caption) { $caption = "Windows" }
    $archLabel = $arch
    if ($arch -match 'ARM64') { $archLabel = "ARM64" }
    elseif ($arch -match '64') { $archLabel = "x64" }
    elseif ($arch -match '32') { $archLabel = "x86" }
    if ($archLabel) { return ("{0} {1}" -f $caption, $archLabel) }
    return $caption
}

# Consolidates current state into a report object without creating a disk file.
function Get-WdReportObject {
    $results = @()
    foreach ($item in $script:WdResults) {
        $results += @{
            module = [string]$item.module
            check_id = [string]$item.check_id
            status = [string]$item.status
            evidence = [string]$item.evidence
            interpretation = [string]$item.interpretation
            recommendation = [string]$item.recommendation
            source = [string]$item.source
            timestamp = [string]$item.timestamp
            title = [string]$item.title
            objective = [string]$item.objective
            severity = [string]$item.severity
            impact = [string]$item.impact
            duration_ms = $item.duration_ms
            is_prerequisite = [bool]$item.is_prerequisite
        }
    }
    $finished = Get-Date
    $duration = $finished - $script:WdStarted
    $modules = @()
    foreach ($name in (Get-WdOrderedModules)) {
        $statuses = @()
        foreach ($item in @(Get-WdDiagnosticItems $script:WdResults)) {
            if ([string]$item.module -eq [string]$name) { $statuses += [string]$item.status }
        }
        $modules += @{
            name = [string]$name
            status = (Get-WdRollupStatus $statuses)
            duration_ms = $script:WdModuleTimings[$name]
        }
    }
    $admin = $false
    $computer = $env:COMPUTERNAME
    $powershell = ""
    if ($script:WdEnv) {
        $admin = [bool]$script:WdEnv.IsAdmin
        if ($script:WdEnv.Computer) { $computer = [string]$script:WdEnv.Computer }
        $powershell = [string]$script:WdEnv.PowerShell
    }
    $eventWindow = ''
    if (@($modules | Where-Object { Test-WdModuleUsesEventPeriod $_.name }).Count -gt 0) {
        $eventWindow = Format-WdEventWindow
    }
    return @{
        event_window = $eventWindow
        execution_id = [string]$script:WdExecutionId
        started = $script:WdStarted.ToString("yyyy-MM-dd HH:mm:ss")
        finished = $finished.ToString("yyyy-MM-dd HH:mm:ss")
        duration = (Format-WdDuration $duration)
        mode = [string]$script:WdMode
        scope = [string]$script:WdScope
        schema_version = 2
        prerequisite_count = @($results | Where-Object { $_.is_prerequisite }).Count
        administrator = $admin
        computer = $computer
        operating_system = (Format-WdOsLabel)
        powershell = $powershell
        counts = (Get-WdStatusCounts)
        modules = $modules
        results = $results
        conclusion = @(Get-WdConclusionLines)
    }
}

# Generates the complete TXT technical report, organized by module and including evidence and recommendations.
function Format-WdTextReport {
    param($Report)
    $builder = New-Object System.Text.StringBuilder
    $privilege = 'Standard user'; if ($Report.administrator) { $privilege = 'Administrator' }
    $items = @(Get-WdDiagnosticItems $Report.results)
    $status = Get-WdRollupStatus @($items | ForEach-Object { $_.status })
    [void]$builder.AppendLine($script:WdRule)
    [void]$builder.AppendLine('Windows Diagnostic Survey (WDS) | Technical diagnostic report')
    [void]$builder.AppendLine("Identifier: $($Report.execution_id) | Scope: $($Report.scope)")
    [void]$builder.AppendLine("Computer: $($Report.computer) | System: $($Report.operating_system)")
    [void]$builder.AppendLine("PowerShell: $($Report.powershell) | Privileges: $privilege")
    [void]$builder.AppendLine("Started: $($Report.started) | Finished: $($Report.finished) | Duration: $($Report.duration)")
    if ($Report.event_window) { [void]$builder.AppendLine("Historical-query period: $($Report.event_window)") }
    [void]$builder.AppendLine($script:WdRule)
    [void]$builder.AppendLine("Overall status: $(Get-WdStatusLabel $status) [$status]")
    [void]$builder.AppendLine("Diagnostic results: $($items.Count) | Prerequisites: $($Report.prerequisite_count)")
    foreach ($key in @('PASS','WARN','FAIL','COLLECTION_ERROR','INCONCLUSIVE','SKIPPED','NOT_APPLICABLE')) {
        [void]$builder.AppendLine(('{0,-23}: {1}' -f (Get-WdStatusLabel $key), $Report.counts[$key]))
    }
    foreach ($module in @($Report.modules)) {
        $moduleItems = @(Get-WdReportModuleItems $Report $module.name)
        [void]$builder.AppendLine('')
        [void]$builder.AppendLine($script:WdRule)
        [void]$builder.AppendLine("MODULE: $(Get-WdModuleDisplayName $module.name) | $(Get-WdStatusLabel $module.status)")
        if ($null -ne $module.duration_ms) { [void]$builder.AppendLine("Module duration: $($module.duration_ms) ms") }
        [void]$builder.AppendLine("Summary: $(Format-WdStatusCounts (Get-WdStatusCountsForResults $moduleItems))")
        $pre = @($moduleItems | Where-Object { $_.is_prerequisite })
        $sorted = @(Get-WdSortedItems (Get-WdDiagnosticItems $moduleItems))
        foreach ($item in @($pre + $sorted)) {
            [void]$builder.AppendLine('--------------------------------------------------------')
            if ($item.is_prerequisite) { [void]$builder.AppendLine('PREREQUISITE (excluded from diagnostic counts)') }
            [void]$builder.AppendLine("[$(Get-WdStatusLabel $item.status)] $(Get-WdCheckDisplayName $item.check_id) [$($item.check_id)]")
            [void]$builder.AppendLine("    Source: $($item.source) | Recorded: $($item.timestamp)")
            [void]$builder.AppendLine("    Indicative severity: $($item.severity)")
            if ($null -ne $item.duration_ms) { [void]$builder.AppendLine("    Measured duration: $($item.duration_ms) ms") }
            foreach ($entry in @(@{label='Objective';value=$item.objective},@{label='Collected information';value=(@(Get-WdEvidenceDisplay $item.evidence) -join "`n")},@{label='Result';value=$item.interpretation},@{label='Impact / limitation';value=$item.impact},@{label='Recommendation';value=$item.recommendation},@{label='Original evidence';value=$item.evidence})) {
                [void]$builder.AppendLine("    $($entry.label):")
                foreach ($line in ([string]$entry.value -split '\r?\n')) { [void]$builder.AppendLine("      $line") }
            }
        }
    }
    [void]$builder.AppendLine($script:WdRule)
    [void]$builder.AppendLine('CONCLUSION')
    foreach ($line in @($Report.conclusion)) { [void]$builder.AppendLine("- $line") }
    [void]$builder.AppendLine('WDS does not apply automatic repairs.')
    return $builder.ToString()
}

# Formats the legacy in-memory HTML view; it is not exposed or saved by the current WDS.
function Format-WdHtmlReport {
    param($Report)
    $builder = New-Object System.Text.StringBuilder
    $privilege = "Usuário padrão"
    if ($Report.administrator) { $privilege = "Administrador" }
    $overallStatuses = New-Object System.Collections.ArrayList
    foreach ($item in @(Get-WdDiagnosticItems $Report.results)) { [void]$overallStatuses.Add([string]$item.status) }
    $overallStatus = Get-WdRollupStatus @($overallStatuses.ToArray())
    [void]$builder.AppendLine("<!DOCTYPE html>")
    [void]$builder.AppendLine("<html lang=""pt-BR""><head><meta charset=""utf-8"">")
    [void]$builder.AppendLine("<title>Windows Diagnostic Survey (WDS) $(ConvertTo-WdHtmlText $Report.execution_id)</title>")
    [void]$builder.AppendLine("<style>")
    [void]$builder.AppendLine(":root{color-scheme:light;font-family:'Segoe UI',Arial,sans-serif;color:#17212b;background:#eef2f7}")
    [void]$builder.AppendLine("body{max-width:1180px;margin:0 auto;padding:2rem;line-height:1.5}")
    [void]$builder.AppendLine("header,.panel,.module-card{background:#fff;border:1px solid #d7e0ea;border-radius:12px;box-shadow:0 2px 8px rgba(24,39,57,.06)}")
    [void]$builder.AppendLine("header{padding:1.6rem 1.8rem;border-top:6px solid #2563eb}h1{margin:0;color:#102a43}h2{margin:0 0 .8rem}h3{margin:1rem 0 .35rem;font-size:1rem}.meta{color:#52616b;margin:.6rem 0 0}.layout{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:.75rem;margin:1rem 0}.metric{padding:1rem;border-radius:10px;background:#f7f9fc;border:1px solid #e5eaf0}.metric strong{display:block;font-size:1.35rem}.panel{padding:1.25rem 1.4rem;margin:1.25rem 0}.module-nav{display:flex;flex-wrap:wrap;gap:.5rem;padding:0;margin:0;list-style:none}.module-nav a{display:block;padding:.45rem .7rem;background:#f1f5f9;border-radius:7px;color:#173d72;text-decoration:none}.module-card{padding:1.35rem;margin:1.25rem 0;border-left:6px solid #94a3b8}.module-card.PASS{border-left-color:#15803d}.module-card.WARN{border-left-color:#b7791f}.module-card.FAIL{border-left-color:#b42318}.module-card.SKIPPED,.module-card.INCONCLUSIVE{border-left-color:#64748b}.module-card.COLLECTION_ERROR{border-left-color:#7e22ce}.module-head{display:flex;gap:.7rem;align-items:center;flex-wrap:wrap}.muted{color:#617282}.badge{display:inline-block;border-radius:999px;padding:.2rem .55rem;font-size:.82rem;font-weight:700;background:#e2e8f0;color:#334155}.badge.PASS{background:#dcfce7;color:#166534}.badge.WARN{background:#fef3c7;color:#92400e}.badge.FAIL{background:#fee2e2;color:#991b1b}.badge.SKIPPED,.badge.INCONCLUSIVE{background:#e2e8f0;color:#475569}.badge.COLLECTION_ERROR{background:#f3e8ff;color:#6b21a8}details{margin:.85rem 0;border:1px solid #e2e8f0;border-radius:8px;padding:.75rem 1rem}summary{cursor:pointer;font-weight:600}pre{white-space:pre-wrap;word-break:break-word;background:#f8fafc;border:1px solid #e5eaf0;padding:.8rem;border-radius:7px;margin:.45rem 0}.next-steps{border-left:6px solid #2563eb}.next-steps li{margin:.45rem 0}@media print{body{padding:0;background:#fff}.module-card,.panel,header{box-shadow:none}.module-nav{display:none}}")
    [void]$builder.AppendLine("</style></head><body>")
    [void]$builder.AppendLine("<header><h1>Windows Diagnostic Survey (WDS) — Relatório de Diagnóstico</h1><p class=""meta"">Identificador: $(ConvertTo-WdHtmlText $Report.execution_id) · Computador: $(ConvertTo-WdHtmlText $Report.computer)<br>Sistema: $(ConvertTo-WdHtmlText $Report.operating_system) · PowerShell: $(ConvertTo-WdHtmlText $Report.powershell) · Privilégios: $privilege<br>Início: $(ConvertTo-WdHtmlText $Report.started) · Fim: $(ConvertTo-WdHtmlText $Report.finished) · Duração: $(ConvertTo-WdHtmlText $Report.duration)</p></header>")
    if ($Report.event_window) { [void]$builder.AppendLine("<p>Período das consultas históricas: $(ConvertTo-WdHtmlText $Report.event_window)</p>") }
    [void]$builder.AppendLine("<section class=""panel""><h2>Visão geral</h2><p><span class=""badge $overallStatus"">$(Get-WdStatusLabel $overallStatus)</span> Situação geral da execução</p><div class=""layout"">")
    foreach ($key in @("PASS", "WARN", "FAIL", "SKIPPED", "INCONCLUSIVE", "COLLECTION_ERROR", "NOT_APPLICABLE")) {
        [void]$builder.AppendLine("<div class=""metric""><span class=""badge $key"">$(Get-WdStatusLabel $key)</span><strong>$($Report.counts[$key])</strong><span class=""muted"">$key</span></div>")
    }
    [void]$builder.AppendLine("</div></section>")
    [void]$builder.AppendLine("<section class=""panel""><h2>Módulos executados</h2><ul class=""module-nav"">")
    $moduleNumber = 0
    foreach ($module in @($Report.modules)) {
        $moduleNumber++
        $status = [string]$module.status
        $moduleItems = @(Get-WdReportModuleItems -Report $Report -ModuleName ([string]$module.name))
        [void]$builder.AppendLine("<li><a href=""#module-$moduleNumber""><span class=""badge $status"">$(Get-WdStatusLabel $status)</span> $(ConvertTo-WdHtmlText (Get-WdModuleDisplayName $module.name)) ($($moduleItems.Count))</a></li>")
    }
    [void]$builder.AppendLine("</ul></section>")
    $moduleNumber = 0
    foreach ($module in @($Report.modules)) {
        $moduleNumber++
        $status = [string]$module.status
        $moduleItems = @(Get-WdReportModuleItems -Report $Report -ModuleName ([string]$module.name))
        $moduleCounts = Get-WdStatusCountsForResults $moduleItems
        [void]$builder.AppendLine("<section id=""module-$moduleNumber"" class=""module-card $status""><div class=""module-head""><h2>$(ConvertTo-WdHtmlText (Get-WdModuleDisplayName $module.name))</h2><span class=""badge $status"">$(Get-WdStatusLabel $status)</span></div><p class=""muted"">$($moduleItems.Count) verificações · $(ConvertTo-WdHtmlText (Format-WdStatusCounts $moduleCounts))</p>")
        foreach ($item in @(@($moduleItems | Where-Object { $_.is_prerequisite }) + @(Get-WdSortedItems (Get-WdDiagnosticItems $moduleItems)))) {
            $itemStatus = [string]$item.status
            [void]$builder.AppendLine("<details><summary><span class=""badge $itemStatus"">$(Get-WdStatusLabel $itemStatus)</span> $(ConvertTo-WdHtmlText (Get-WdCheckDisplayName $item.check_id)) <span class=""muted"">[$(ConvertTo-WdHtmlText $item.check_id)]</span></summary>")
            [void]$builder.AppendLine("<p class=""muted"">Fonte: $(ConvertTo-WdHtmlText $item.source) · Registro: $(ConvertTo-WdHtmlText $item.timestamp)</p>")
            [void]$builder.AppendLine("<h3>Objetivo</h3><p>$(ConvertTo-WdHtmlText $item.objective)</p><h3>Severidade indicativa</h3><p>$(ConvertTo-WdHtmlText $item.severity)</p><h3>Impacto / limite</h3><p>$(ConvertTo-WdHtmlText $item.impact)</p>")
            [void]$builder.AppendLine("<h3>Evidência</h3><pre>$(ConvertTo-WdHtmlText $item.evidence)</pre>")
            [void]$builder.AppendLine("<h3>Leitura do WDS</h3><p>$(ConvertTo-WdHtmlText $item.interpretation)</p>")
            [void]$builder.AppendLine("<h3>Próximo passo sugerido</h3><p>$(ConvertTo-WdHtmlText $item.recommendation)</p></details>")
        }
        [void]$builder.AppendLine("</section>")
    }
    [void]$builder.AppendLine("<aside class=""panel next-steps""><h2>Conclusão e próximos passos</h2><ul>")
    foreach ($line in @($Report.conclusion)) {
        [void]$builder.AppendLine("<li>$(ConvertTo-WdHtmlText $line)</li>")
    }
    [void]$builder.AppendLine("</ul></aside></body></html>")
    return $builder.ToString()
}

# Legacy JSON serializer for internal compatibility; WDS persists TXT reports only.
function ConvertTo-WdManualJson {
    param($Report)
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.AppendLine("{")
    [void]$builder.AppendLine(("  ""execution_id"": {0}," -f (ConvertTo-WdJsonString $Report.execution_id)))
    [void]$builder.AppendLine(("  ""started"": {0}," -f (ConvertTo-WdJsonString $Report.started)))
    [void]$builder.AppendLine(("  ""finished"": {0}," -f (ConvertTo-WdJsonString $Report.finished)))
    [void]$builder.AppendLine(("  ""duration"": {0}," -f (ConvertTo-WdJsonString $Report.duration)))
    [void]$builder.AppendLine(("  ""mode"": {0}," -f (ConvertTo-WdJsonString $Report.mode)))
    [void]$builder.AppendLine(("  ""scope"": {0}," -f (ConvertTo-WdJsonString $Report.scope)))
    [void]$builder.AppendLine(("  ""event_window"": {0}," -f (ConvertTo-WdJsonString $Report.event_window)))
    [void]$builder.AppendLine(('  "schema_version": {0},' -f $Report.schema_version))
    [void]$builder.AppendLine(('  "prerequisite_count": {0},' -f $Report.prerequisite_count))
    if ($Report.administrator) {
        [void]$builder.AppendLine('  "administrator": true,')
    }
    else {
        [void]$builder.AppendLine('  "administrator": false,')
    }
    [void]$builder.AppendLine(("  ""computer"": {0}," -f (ConvertTo-WdJsonString $Report.computer)))
    [void]$builder.AppendLine(("  ""operating_system"": {0}," -f (ConvertTo-WdJsonString $Report.operating_system)))
    [void]$builder.AppendLine(("  ""powershell"": {0}," -f (ConvertTo-WdJsonString $Report.powershell)))
    [void]$builder.AppendLine("  ""counts"": {")
    $countKeys = @("PASS", "WARN", "FAIL", "SKIPPED", "INCONCLUSIVE", "COLLECTION_ERROR", "NOT_APPLICABLE")
    for ($i = 0; $i -lt $countKeys.Count; $i++) {
        $comma = ","
        if ($i -eq ($countKeys.Count - 1)) { $comma = "" }
        [void]$builder.AppendLine(("    ""{0}"": {1}{2}" -f $countKeys[$i], [int]$Report.counts[$countKeys[$i]], $comma))
    }
    [void]$builder.AppendLine("  },")
    [void]$builder.AppendLine("  ""modules"": [")
    $moduleList = @($Report.modules)
    for ($i = 0; $i -lt $moduleList.Count; $i++) {
        $comma = ","
        if ($i -eq ($moduleList.Count - 1)) { $comma = "" }
        $entry = $moduleList[$i]
        $durationValue = 'null'; if ($null -ne $entry.duration_ms) { $durationValue = [string][long]$entry.duration_ms }
        [void]$builder.AppendLine(('    {{"name": {0}, "status": {1}, "duration_ms": {2}}}{3}' -f (ConvertTo-WdJsonString $entry.name), (ConvertTo-WdJsonString $entry.status), $durationValue, $comma))
    }
    [void]$builder.AppendLine("  ],")
    [void]$builder.AppendLine("  ""results"": [")
    $resultList = @($Report.results)
    for ($i = 0; $i -lt $resultList.Count; $i++) {
        $comma = ","
        if ($i -eq ($resultList.Count - 1)) { $comma = "" }
        $entry = $resultList[$i]
        [void]$builder.AppendLine("    {")
        [void]$builder.AppendLine(("      ""module"": {0}," -f (ConvertTo-WdJsonString $entry.module)))
        [void]$builder.AppendLine(("      ""check_id"": {0}," -f (ConvertTo-WdJsonString $entry.check_id)))
        [void]$builder.AppendLine(("      ""status"": {0}," -f (ConvertTo-WdJsonString $entry.status)))
        [void]$builder.AppendLine(("      ""evidence"": {0}," -f (ConvertTo-WdJsonString $entry.evidence)))
        [void]$builder.AppendLine(("      ""interpretation"": {0}," -f (ConvertTo-WdJsonString $entry.interpretation)))
        [void]$builder.AppendLine(("      ""recommendation"": {0}," -f (ConvertTo-WdJsonString $entry.recommendation)))
        [void]$builder.AppendLine(("      ""source"": {0}," -f (ConvertTo-WdJsonString $entry.source)))
        [void]$builder.AppendLine(("      ""title"": {0}," -f (ConvertTo-WdJsonString $entry.title)))
        [void]$builder.AppendLine(("      ""objective"": {0}," -f (ConvertTo-WdJsonString $entry.objective)))
        [void]$builder.AppendLine(("      ""severity"": {0}," -f (ConvertTo-WdJsonString $entry.severity)))
        [void]$builder.AppendLine(("      ""impact"": {0}," -f (ConvertTo-WdJsonString $entry.impact)))
        $durationValue = 'null'; if ($null -ne $entry.duration_ms) { $durationValue = [string][long]$entry.duration_ms }
        $preValue = ([string][bool]$entry.is_prerequisite).ToLowerInvariant()
        [void]$builder.AppendLine(('      "duration_ms": {0},' -f $durationValue))
        [void]$builder.AppendLine(('      "is_prerequisite": {0},' -f $preValue))
        [void]$builder.AppendLine(("      ""timestamp"": {0}" -f (ConvertTo-WdJsonString $entry.timestamp)))
        [void]$builder.AppendLine("    }$comma")
    }
    [void]$builder.AppendLine("  ],")
    [void]$builder.AppendLine("  ""conclusion"": [")
    $conclusionList = @($Report.conclusion)
    for ($i = 0; $i -lt $conclusionList.Count; $i++) {
        $comma = ","
        if ($i -eq ($conclusionList.Count - 1)) { $comma = "" }
        [void]$builder.AppendLine(("    {0}{1}" -f (ConvertTo-WdJsonString ([string]$conclusionList[$i])), $comma))
    }
    [void]$builder.AppendLine("  ]")
    [void]$builder.AppendLine("}")
    return $builder.ToString()
}

# Routes to the legacy in-memory JSON serializer; it is not part of the current export flow.
function ConvertTo-WdReportJson {
    param($Report)
    if ($PSVersionTable.PSVersion.Major -ge 3 -and (Get-Command ConvertTo-Json -ErrorAction SilentlyContinue)) {
        return ($Report | ConvertTo-Json -Depth 8)
    }
    return (ConvertTo-WdManualJson $Report)
}

# Returns a text summary for programmatic callers without writing directly to the console.
function Format-WdInteractiveSummary {
    param($Report, [string]$LogPath)
    # Retained for callers that need text instead of host output.
    $items = @(Get-WdDiagnosticItems $Report.results)
    $status = Get-WdRollupStatus @($items | ForEach-Object { $_.status })
    "Windows Diagnostic Survey (WDS) | Diagnostic result"
    "Overall status: $(Get-WdStatusLabel $status)"
    "Checks: $(Format-WdStatusCounts $Report.counts)"
    if ($Report.event_window) { "Historical-query period: $($Report.event_window)" }
    foreach ($item in @(Get-WdSortedItems $items)) {
        "[$(Get-WdStatusLabel $item.status)] $(Get-WdCheckDisplayName $item.check_id)"
        "    Result: $($item.interpretation)"
    }
    if ($LogPath) { "TXT report saved: $LogPath" }
    else { 'TXT report not saved. Export is optional.' }
}

# Finalizes the in-memory report and clears the previous-run file reference.
function Publish-WdReport {
    # Finaliza o diagnóstico em memória, sem criar diretórios ou arquivos.
    $script:WdLastLogPath = $null
    return (Get-WdReportObject)
}

# Explicitly persists the report as UTF-8 BOM in reports; .txt is the only supported output.
function Save-WdReport {
    [CmdletBinding()]
    param($Report)

    # A gravação só ocorre após uma escolha explícita na navegação.
    $content = Format-WdTextReport $Report
    $extension = '.txt'

    $directory = Join-Path $script:WdRoot 'reports' -ErrorAction Stop
    $path = Join-Path $directory ($Report.execution_id + $extension) -ErrorAction Stop
    if (-not (Test-Path -LiteralPath $directory -PathType Container -ErrorAction Stop)) {
        New-Item -ItemType Directory -Path $directory -ErrorAction Stop | Out-Null
    }
    $utf8 = New-Object System.Text.UTF8Encoding $true
    [System.IO.File]::WriteAllText($path, [string]$content, $utf8)
    return $path
}

# Detects whether the current process has an administrator token; it never attempts elevation.
function Test-WdIsAdmin {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

# Gets the PowerShell host version while tolerating incomplete hosts.
function Get-WdPowerShellVersion {
    if ($PSVersionTable -and $PSVersionTable.PSVersion) {
        return $PSVersionTable.PSVersion
    }
    return $Host.Version
}

# Identifies the running PowerShell-process architecture, distinct from system architecture.
function Get-WdRuntimeArchitecture {
    $is64 = $false
    try {
        $is64 = [bool][System.Environment]::Is64BitOperatingSystem
    }
    catch {
        $probe = ([string]$env:PROCESSOR_ARCHITECTURE + " " + [string]$env:PROCESSOR_ARCHITEW6432)
        if ($probe -match '(?i)(AMD64|IA64|ARM64|64)') { $is64 = $true }
    }
    $processBits = "32 bits"
    if ([IntPtr]::Size -eq 8) { $processBits = "64 bits" }
    $osBits = "32 bits"
    if ($is64) { $osBits = "64 bits" }
    return @{
        OperatingSystem = $osBits
        Process = $processBits
        Is64BitOperatingSystem = $is64
    }
}

<#
.SYNOPSIS
    Valida plataforma, arquitetura, versão do Windows e versão do PowerShell antes da execução.

.DESCRIPTION
    A execução é bloqueada fora do Windows ou quando não há informações mínimas para determinar
    compatibilidade. O resultado é utilizado no cabeçalho do menu e pelos módulos subsequentes.
#>
function Test-WdStartupEnvironment {
    $problems = New-Object System.Collections.ArrayList
    $platform = ""
    $windowsVersion = ""
    try {
        $platform = [string][System.Environment]::OSVersion.Platform
        $windowsVersion = [string][System.Environment]::OSVersion.Version
    }
    catch {
        [void]$problems.Add("Não foi possível identificar a plataforma: $($_.Exception.Message)")
    }
    $isWindows = ($platform -eq "Win32NT")
    if (-not $isWindows) {
        [void]$problems.Add("O WDS funciona apenas no Windows. Plataforma detectada: $platform.")
    }
    $powerShell = Get-WdPowerShellVersion
    if ($null -eq $powerShell -or $powerShell.Major -lt 2) {
        [void]$problems.Add("O WDS requer Windows PowerShell 2.0 ou posterior.")
    }
    $architecture = Get-WdRuntimeArchitecture
    return @{
        IsWindows = $isWindows
        Platform = $platform
        WindowsVersion = $windowsVersion
        PowerShellVersion = $powerShell
        OperatingSystemArchitecture = [string]$architecture.OperatingSystem
        ProcessArchitecture = [string]$architecture.Process
        Is64BitOperatingSystem = [bool]$architecture.Is64BitOperatingSystem
        Problems = @($problems.ToArray())
    }
}

# Displays only the initial-validation summary and blockers that prevent safe execution.
function Show-WdStartupEnvironment {
    param($Startup)
    Write-WdTitle 'Initial environment check'
    Write-WdLine "Plataforma: $($Startup.Platform) | Windows: $($Startup.WindowsVersion)"
    Write-WdLine "Arquitetura: $($Startup.OperatingSystemArchitecture) | Processo: $($Startup.ProcessArchitecture)"
    Write-WdLine "PowerShell: $($Startup.PowerShellVersion)"
    foreach ($problem in @($Startup.Problems)) { Write-WdLine "[BLOQUEADO] $problem" 'Red' }
}

# Evaluates whether the detected Windows version is within WDS supported scope.
function Get-WdWindowsSupport {
    if (-not $script:WdEnv) {
        return @{ Supported = $false; Reason = "A versão do Windows não foi identificada." }
    }
    $major = [int]$script:WdEnv.Major
    $minor = [int]$script:WdEnv.Minor
    $servicePack = [int]$script:WdEnv.ServicePackMajor
    if ($major -gt 6 -or ($major -eq 6 -and $minor -ge 2)) {
        return @{ Supported = $true; Reason = "Versão compatível do Windows detectada." }
    }
    if ($major -eq 6 -and $minor -eq 1 -and $servicePack -ge 1) {
        return @{ Supported = $true; Reason = "Windows 7 SP1 detectado." }
    }
    return @{ Supported = $false; Reason = "O WDS requer Windows 7 SP1 ou posterior. Versão detectada: $($script:WdEnv.Version)." }
}

# Enables compatible TLS protocols for the current session only when web queries are needed.
function Enable-WdTls {
    try {
        $current = [int][Net.ServicePointManager]::SecurityProtocol
        foreach ($name in @("Tls", "Tls11", "Tls12")) {
            try {
                $value = [int][Enum]::Parse([Net.SecurityProtocolType], $name)
                $current = $current -bor $value
            }
            catch { }
        }
        [Net.ServicePointManager]::SecurityProtocol = $current
    }
    catch { }
}

# Runs a CIM/WMI query with fallback and returns items, source, and error without stopping the module.
function Get-WdWmi {
    param(
        [string]$ClassName,
        [string]$Namespace = "root\cimv2",
        [string]$Filter
    )
    $info = @{
        Items = @()
        Source = ""
        Error = $null
    }
    if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
        try {
            if ($Filter) {
                $info.Items = @(Get-CimInstance -ClassName $ClassName -Namespace $Namespace -Filter $Filter -ErrorAction Stop)
            }
            else {
                $info.Items = @(Get-CimInstance -ClassName $ClassName -Namespace $Namespace -ErrorAction Stop)
            }
            $info.Source = "CIM"
            return $info
        }
        catch {
            $info.Error = $_.Exception.Message
        }
    }
    if (Get-Command Get-WmiObject -ErrorAction SilentlyContinue) {
        try {
            if ($Filter) {
                $info.Items = @(Get-WmiObject -Class $ClassName -Namespace $Namespace -Filter $Filter -ErrorAction Stop)
            }
            else {
                $info.Items = @(Get-WmiObject -Class $ClassName -Namespace $Namespace -ErrorAction Stop)
            }
            $info.Source = "WMI"
            $info.Error = $null
            return $info
        }
        catch {
            $info.Error = $_.Exception.Message
        }
    }
    elseif (-not $info.Error) {
        $info.Error = "Neither CIM nor WMI cmdlets are available."
    }
    return $info
}

# Resolve System32 considerando redirecionamento de processos 32 bits em Windows 64 bits.
function Get-WdSystem32Path {
    param([string]$FileName)
    $windir = $env:SystemRoot
    $native = Join-Path $windir ("Sysnative\" + $FileName)
    if (Test-Path -LiteralPath $native) { return $native }
    return (Join-Path $windir ("System32\" + $FileName))
}

# Locates a native Windows tool without searching untrusted directories.
function Get-WdSystemTool {
    param([string]$FileName)
    $path = Get-WdSystem32Path $FileName
    if (Test-Path -LiteralPath $path) { return $path }
    return $null
}

# Records available or missing module prerequisites without classifying them as passed diagnostics.
function Add-WdModuleReadiness {
    param(
        [string]$Module,
        [string[]]$NativeTools = @(),
        [string[]]$AnyCmdlets = @(),
        [bool]$RequiresAdmin = $false
    )
    $available = New-Object System.Collections.ArrayList
    $missing = New-Object System.Collections.ArrayList
    foreach ($tool in @($NativeTools)) {
        if (Get-WdSystemTool $tool) {
            [void]$available.Add("${tool}: disponível")
        }
        else {
            [void]$missing.Add("${tool}: não encontrado")
        }
    }
    if (@($AnyCmdlets).Count -gt 0) {
        $found = $false
        foreach ($command in @($AnyCmdlets)) {
            if (Get-Command $command -ErrorAction SilentlyContinue) {
                [void]$available.Add("${command}: disponível")
                $found = $true
            }
        }
        if (-not $found) {
            [void]$missing.Add("Nenhum destes cmdlets está disponível: $($AnyCmdlets -join ', ')")
        }
    }
    if ($RequiresAdmin) {
        if ($script:WdEnv -and $script:WdEnv.IsAdmin) {
            [void]$available.Add("Sessão administrativa: sim")
        }
        else {
            [void]$missing.Add("Sessão administrativa: necessária para verificações protegidas")
        }
    }
    if ($missing.Count -eq 0) {
        $evidence = "Todos os pré-requisitos declarados estão disponíveis."
        if ($available.Count -gt 0) { $evidence = $available -join "`n" }
        New-WdResult -Module $Module -CheckId "MODULE_PREREQUISITES" -Status "PASS" -Source "module preflight" -Evidence $evidence -Interpretation "O módulo pode tentar executar as verificações declaradas. Cada verificação ainda valida seus dados e permissões." -Recommendation "Analise cada resultado separadamente; disponibilidade não é um diagnóstico de saúde."
        return
    }
    $evidenceLines = New-Object System.Collections.ArrayList
    foreach ($item in @($available)) { [void]$evidenceLines.Add($item) }
    foreach ($item in @($missing)) { [void]$evidenceLines.Add($item) }
    New-WdResult -Module $Module -CheckId "MODULE_PREREQUISITES" -Status "WARN" -Source "module preflight" -Evidence ($evidenceLines -join "`n") -Interpretation "Alguns pré-requisitos estão indisponíveis. As verificações independentes serão tentadas e as indisponíveis serão identificadas." -Recommendation "Não instale componentes apenas para este diagnóstico. Analise as verificações não executadas e os erros de coleta."
}

# Starts an allowed process, captures output/error, applies a time limit, and does not alter its arguments.
function Invoke-WdProcess {
    param(
        [string]$FilePath,
        [string]$Arguments,
        [int]$TimeoutSeconds = 60
    )
    $stdout = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
    $stderr = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
    $result = @{
        ExitCode = $null
        StdOut = ""
        StdErr = ""
        TimedOut = $false
        Error = $null
    }
    if (-not (Test-Path -LiteralPath $FilePath)) {
        $result.Error = "Command not found: $FilePath"
        return $result
    }
    $process = $null
    $outEvent = $null
    $errEvent = $null
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $FilePath
        $psi.Arguments = $Arguments
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        if ($psi.PSObject.Properties["StandardOutputEncoding"]) {
            $psi.StandardOutputEncoding = [System.Text.Encoding]::Default
            $psi.StandardErrorEncoding = [System.Text.Encoding]::Default
        }
        $process = New-Object System.Diagnostics.Process
        $process.StartInfo = $psi
        $process.EnableRaisingEvents = $true
        $outEvent = Register-ObjectEvent -InputObject $process -EventName OutputDataReceived -MessageData $stdout -Action {
            if ($null -ne $EventArgs.Data) { [void]$Event.MessageData.Add([string]$EventArgs.Data) }
        }
        $errEvent = Register-ObjectEvent -InputObject $process -EventName ErrorDataReceived -MessageData $stderr -Action {
            if ($null -ne $EventArgs.Data) { [void]$Event.MessageData.Add([string]$EventArgs.Data) }
        }
        [void]$process.Start()
        $process.BeginOutputReadLine()
        $process.BeginErrorReadLine()
        $finished = $process.WaitForExit($TimeoutSeconds * 1000)
        if (-not $finished) {
            $result.TimedOut = $true
            try { $process.Kill() } catch { }
            try { [void]$process.WaitForExit(5000) } catch { }
        }
        else {
            $process.WaitForExit() | Out-Null
        }
        Start-Sleep -Milliseconds 200
        try { $result.ExitCode = $process.ExitCode } catch { }
        $result.StdOut = ($stdout -join "`n")
        $result.StdErr = ($stderr -join "`n")
    }
    catch {
        $result.Error = $_.Exception.Message
    }
    finally {
        if ($outEvent) {
            Unregister-Event -SourceIdentifier $outEvent.Name -ErrorAction SilentlyContinue
            Remove-Job -Id $outEvent.Id -Force -ErrorAction SilentlyContinue
        }
        if ($errEvent) {
            Unregister-Event -SourceIdentifier $errEvent.Name -ErrorAction SilentlyContinue
            Remove-Job -Id $errEvent.Id -Force -ErrorAction SilentlyContinue
        }
        if ($process) { $process.Dispose() }
    }
    return $result
}

# Extrai o percentual de perda do texto retornado pelo ping em diferentes idiomas.
function Get-WdPingLossPercent {
    param([string]$Text)
    $match = [regex]::Match([string]$Text, '\(\s*(\d+)\s*%')
    if ($match.Success) { return [int]$match.Groups[1].Value }
    return $null
}

# Extracts average latency in milliseconds from ping output.
function Get-WdPingAverageMs {
    param([string]$Text)
    $matches = [regex]::Matches([string]$Text, '(?i)(Average|M[eé]dia|Media)\s*=\s*(\d+)')
    if ($matches.Count -lt 1) { return $null }
    return [int]$matches[$matches.Count - 1].Groups[2].Value
}

# Runs ping with a controlled count and returns normalized metrics to network modules.
function Invoke-WdPing {
    param([string]$Target, [int]$Count = 4)
    $payload = @{
        Error = $null
        Loss = $null
        Average = $null
        Text = ""
        TimedOut = $false
    }
    if (-not (Test-WdIPv4 $Target)) {
        $payload.Error = "Target is not a usable IPv4 address."
        return $payload
    }
    $ping = Get-WdSystemTool "ping.exe"
    if (-not $ping) {
        $payload.Error = "ping.exe is not available."
        return $payload
    }
    $timeout = ($Count * 2) + 10
    $proc = Invoke-WdProcess -FilePath $ping -Arguments ("-n {0} -w 1000 {1}" -f $Count, $Target) -TimeoutSeconds $timeout
    $text = Limit-WdText (($proc.StdOut + "`n" + $proc.StdErr)) 800
    $payload.Error = $proc.Error
    $payload.TimedOut = [bool]$proc.TimedOut
    $payload.Text = $text
    $payload.Loss = Get-WdPingLossPercent $text
    $payload.Average = Get-WdPingAverageMs $text
    return $payload
}

# Tests a TCP port with a short timeout; success represents transport connection only.
function Test-WdTcpPort {
    param([string]$Target, [int]$Port, [int]$TimeoutMs = 5000)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect($Target, $Port, $null, $null)
        $completed = $async.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if (-not $completed) { return $false }
        $client.EndConnect($async)
        return [bool]$client.Connected
    }
    catch {
        return $false
    }
    finally {
        $client.Close()
    }
}

# Resolves IP addresses for a DNS name without classifying the result as a diagnostic.
function Resolve-WdHostAddresses {
    param([string]$Name)
    try {
        return @([System.Net.Dns]::GetHostAddresses($Name))
    }
    catch {
        return @()
    }
}

# Normalizes a scalar, collection, or null value into a text list for safe processing.
function ConvertTo-WdStringList {
    param($Value)
    $items = New-Object System.Collections.ArrayList
    if ($null -eq $Value) { return @() }
    foreach ($entry in @($Value)) {
        if ($null -ne $entry -and -not [string]::IsNullOrEmpty([string]$entry)) {
            [void]$items.Add([string]$entry)
        }
    }
    return @($items.ToArray())
}

# Converts dates from CIM/WMI and events, returning null when a value is not interpretable.
function ConvertTo-WdDate {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value }
    try {
        return [System.Management.ManagementDateTimeConverter]::ToDateTime([string]$Value)
    }
    catch {
        return $null
    }
}

# Opens the requested HKLM or HKCU root and reports whether the caller must close it afterward.
function Get-WdRegistryRoot {
    param([string]$Hive)
    $hiveName = "LocalMachine"
    if ($Hive -eq "HKCU") { $hiveName = "CurrentUser" }
    try {
        $hiveEnum = [Enum]::Parse([Microsoft.Win32.RegistryHive], $hiveName)
        $view = [Enum]::Parse([Microsoft.Win32.RegistryView], "Registry64")
        $opened = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hiveEnum, $view)
        return @{ Key = $opened; Close = $true }
    }
    catch {
        $staticKey = [Microsoft.Win32.Registry]::LocalMachine
        if ($Hive -eq "HKCU") { $staticKey = [Microsoft.Win32.Registry]::CurrentUser }
        return @{ Key = $staticKey; Close = $false }
    }
}

# Reads a Registry value without modifying it and distinguishes absence from access error.
function Get-WdRegistryValue {
    param([string]$Hive, [string]$Path, [string]$Name)
    $root = $null
    $key = $null
    $found = $false
    $value = $null
    $errorText = $null
    try {
        $root = Get-WdRegistryRoot $Hive
        $key = $root.Key.OpenSubKey($Path)
        if ($key) {
            foreach ($existing in @($key.GetValueNames())) {
                if ([string]$existing -eq $Name) { $found = $true }
            }
            if ($found) { $value = $key.GetValue($Name, $null) }
        }
    }
    catch {
        $errorText = $_.Exception.Message
    }
    finally {
        if ($key) { $key.Close() }
        if ($root -and $root.Close -and $root.Key) { $root.Key.Close() }
    }
    return @{ Found = $found; Value = $value; Error = $errorText }
}

# Checks Registry-key existence without creating, altering, or removing keys.
function Test-WdRegistryKey {
    param([string]$Hive, [string]$Path)
    $root = $null
    $key = $null
    $exists = $false
    try {
        $root = Get-WdRegistryRoot $Hive
        $key = $root.Key.OpenSubKey($Path)
        if ($key) { $exists = $true }
    }
    catch {
        $exists = $false
    }
    finally {
        if ($key) { $key.Close() }
        if ($root -and $root.Close -and $root.Key) { $root.Key.Close() }
    }
    return $exists
}

# Normalizes Registry data, including multivalue entries, for textual evidence.
function Format-WdRegistryData {
    param($Value)
    if ($null -eq $Value) { return "" }
    if ($Value -is [Array]) { return [string]($Value -join "; ") }
    return [string]$Value
}

# Collects basic Windows identity and stores it for session modules and headers.
function Initialize-WdEnvironment {
    if (-not $script:WdStartup) {
        $script:WdStartup = Test-WdStartupEnvironment
    }
    $version = Get-WdPowerShellVersion
    $startupVersion = ""
    $startupArchitecture = ""
    $startupProcessArchitecture = ""
    if ($script:WdStartup) {
        $startupVersion = [string]$script:WdStartup.WindowsVersion
        $startupArchitecture = [string]$script:WdStartup.OperatingSystemArchitecture
        $startupProcessArchitecture = [string]$script:WdStartup.ProcessArchitecture
    }
    $startupMajor = 0
    $startupMinor = 0
    if ($startupVersion) {
        $startupParts = $startupVersion.Split(".")
        if ($startupParts.Length -ge 1) { $startupMajor = [int]$startupParts[0] }
        if ($startupParts.Length -ge 2) { $startupMinor = [int]$startupParts[1] }
    }
    $script:WdEnv = @{
        CaptionRaw = ""
        Version = $startupVersion
        Build = ""
        Architecture = $startupArchitecture
        ProcessArchitecture = $startupProcessArchitecture
        PowerShell = ("{0}.{1}" -f $version.Major, $version.Minor)
        IsAdmin = (Test-WdIsAdmin)
        Computer = $env:COMPUTERNAME
        Major = $startupMajor
        Minor = $startupMinor
        ServicePackMajor = 0
        IsSupported = $false
    }
    $os = Get-WdWmi -ClassName "Win32_OperatingSystem"
    if ($os.Items.Count -gt 0) {
        $item = $os.Items[0]
        $script:WdEnv.CaptionRaw = [string]$item.Caption
        $script:WdEnv.Version = [string]$item.Version
        $script:WdEnv.Build = [string]$item.BuildNumber
        $script:WdEnv.Architecture = [string]$item.OSArchitecture
        $script:WdEnv.ServicePackMajor = [int]$item.ServicePackMajorVersion
        $parts = $script:WdEnv.Version.Split(".")
        if ($parts.Length -ge 1) { $script:WdEnv.Major = [int]$parts[0] }
        if ($parts.Length -ge 2) { $script:WdEnv.Minor = [int]$parts[1] }
    }
    $support = Get-WdWindowsSupport
    $script:WdEnv.IsSupported = [bool]$support.Supported
    Enable-WdTls
    $script:WdNetSnapshot = $null
}

# Reports whether the Windows version supports the DISM integrity checks used by WDS.
function Test-WdDismSupported {
    if (-not $script:WdEnv) { return $false }
    if ([int]$script:WdEnv.Major -gt 6) { return $true }
    if ([int]$script:WdEnv.Major -eq 6 -and [int]$script:WdEnv.Minor -ge 2) { return $true }
    return $false
}

# Defines the start and end of the historical window shared by event-based modules.
function Set-WdEventPeriod {
    param(
        [ValidateSet('3 days','7 days','14 days','1 month','3 months')][string]$Period = '7 days',
        [datetime]$EndTime = (Get-Date)
    )
    $script:WdEventPeriod = $Period
    $script:WdEventEnd = $EndTime
    switch ($Period) {
        '3 days'   { $script:WdEventStart = $EndTime.AddDays(-3) }
        '7 days'   { $script:WdEventStart = $EndTime.AddDays(-7) }
        '14 days'  { $script:WdEventStart = $EndTime.AddDays(-14) }
        '1 month'  { $script:WdEventStart = $EndTime.AddMonths(-1) }
        '3 months' { $script:WdEventStart = $EndTime.AddMonths(-3) }
    }
}

# Reports whether a module must request and display the historical-query time window.
function Test-WdModuleUsesEventPeriod {
    param([string]$ModuleName)
    return (@('Event Analyzer','Driver & Device Inspector','Storage Inspector','Memory Inspector') -contains $ModuleName)
}

# Prompts the user for an allowed historical window or lets the run be cancelled.
function Read-WdEventPeriod {
    param([switch]$Full, [string]$ModuleName = 'Event Analyzer')
    while ($true) {
        Clear-WdScreen
        if ($Full) { Write-WdTitle 'Complete diagnostic | Analysis period' }
        else { Write-WdTitle (Get-WdModuleDisplayName $ModuleName) }
        Write-WdSection 'ANALYSIS PERIOD'
        Write-WdLine 'Select the period of historical records to query.'
        if ($Full) { Write-WdLine 'The same period will be used for Windows events, driver installation, disk events, and memory history.' 'Gray' }
        else {
            switch ($ModuleName) {
                'Event Analyzer' { Write-WdLine 'Applies to the queried event categories.' 'Gray' }
                'Driver & Device Inspector' { Write-WdLine 'Applies to SetupAPI log installation sections. Driver inventory and states are current.' 'Gray' }
                'Storage Inspector' { Write-WdLine 'Applies to disk events. Drive capacity and state are current.' 'Gray' }
                'Memory Inspector' { Write-WdLine 'Applies to WHEA events and earlier memory-diagnostic results. Inventory is current.' 'Gray' }
            }
        }
        Write-WdLine 'Only records still available on this computer can be queried.' 'Gray'
        Write-WdLine '[1] Last 3 days'
        Write-WdLine '[2] Last 7 days (default)'
        Write-WdLine '[3] Last 14 days'
        Write-WdLine '[4] Last month'
        Write-WdLine '[5] Last 3 months'
        Write-WdLine '[0] Return without running'
        Write-WdLine ''
        $choice = Read-WdMenuOption 'Select an option [Enter = 7 days]'
        switch ($choice) {
            '1' { return '3 days' }
            '2' { return '7 days' }
            ''  { return '7 days' }
            '3' { return '14 days' }
            '4' { return '1 month' }
            '5' { return '3 months' }
            '0' { return $null }
            default { Write-WdLine 'Invalid option.' 'Yellow'; Read-WdOption 'Press Enter to continue' | Out-Null }
        }
    }
}

# Formats the currently selected event window for evidence, screens, and the report.
function Format-WdEventWindow {
    if ($null -eq $script:WdEventStart -or $null -eq $script:WdEventEnd) {
        Set-WdEventPeriod -Period '7 days'
    }
    return ('{0} | {1:dd/MM/yyyy HH:mm:ss} to {2:dd/MM/yyyy HH:mm:ss} (local time)' -f $script:WdEventPeriod, $script:WdEventStart, $script:WdEventEnd)
}

# Queries modern or legacy events with controlled filters and returns empty collection without treating it as an error.
function Get-WdEvents {
    param(
        [string]$LogName,
        [string]$ProviderName,
        $StartTime,
        [int[]]$Id = @(0),
        [int]$MaxEvents = 100,
        $EndTime
    )
    $bucket = @{
        Records = @()
        Error = $null
        Source = ""
        Empty = $false
    }
    $eventIds = @($Id | Where-Object { $_ -gt 0 })
    if (Get-Command Get-WinEvent -ErrorAction SilentlyContinue) {
        try {
            $filter = @{ LogName = $LogName }
            if ($ProviderName) { $filter.ProviderName = $ProviderName }
            if ($StartTime) { $filter.StartTime = $StartTime }
            if ($EndTime) { $filter.EndTime = $EndTime }
            if ($eventIds.Count -gt 0) { $filter.Id = $eventIds }
            $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop)
            $bucket.Records = @(ConvertTo-WdEventRecords $events)
            $bucket.Source = "Get-WinEvent"
            return $bucket
        }
        catch {
            $message = $_.Exception.Message
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $message -match 'No events were found') {
                $bucket.Empty = $true
                $bucket.Source = "Get-WinEvent"
                return $bucket
            }
            $bucket.Error = $message
        }
    }
    if ($ProviderName -and (Get-Command Get-EventLog -ErrorAction SilentlyContinue)) {
        try {
            $legacy = @{ LogName = $LogName; Source = $ProviderName; ErrorAction = 'Stop' }
            if ($StartTime) { $legacy.After = $StartTime }
            if ($EndTime) { $legacy.Before = $EndTime }
            if ($eventIds.Count -gt 0) {
                # Apply the ID filter before limiting the number of returned records.
                $events = @(Get-EventLog @legacy | Where-Object { $eventIds -contains [int]$_.EventID } | Select-Object -First $MaxEvents)
            }
            else {
                $legacy.Newest = $MaxEvents
                $events = @(Get-EventLog @legacy)
            }
            $bucket.Records = @(ConvertTo-WdEventRecords $events)
            $bucket.Source = "Get-EventLog"
            $bucket.Error = $null
            return $bucket
        }
        catch {
            $message = $_.Exception.Message
            if ($message -match 'No matches found|N[aã]o foram encontrados') {
                $bucket.Empty = $true
                $bucket.Source = "Get-EventLog"
                $bucket.Error = $null
                return $bucket
            }
            if (-not $bucket.Error) { $bucket.Error = $message }
        }
    }
    if (-not $bucket.Source -and -not $bucket.Error) {
        $bucket.Error = "No event query cmdlet is available."
    }
    return $bucket
}

# Converte formatos de eventos modernos e legados para o contrato simplificado usado pelo WDS.
function ConvertTo-WdEventRecords {
    param($Events)
    $list = New-Object System.Collections.ArrayList
    foreach ($entry in @($Events)) {
        if ($null -eq $entry) { continue }
        $time = $null
        $id = 0
        $provider = ""
        $propertyNames = @($entry.PSObject.Properties | ForEach-Object { $_.Name })
        $hasCreated = $false
        foreach ($propertyName in $propertyNames) {
            if ($propertyName -eq "TimeCreated") { $hasCreated = $true }
        }
        if ($hasCreated) {
            $time = $entry.TimeCreated
            $id = [int]$entry.Id
            $provider = [string]$entry.ProviderName
        }
        else {
            $time = $entry.TimeGenerated
            $id = [int]$entry.EventID
            $provider = [string]$entry.Source
        }
        [void]$list.Add(@{
            Time = $time
            Id = $id
            Provider = $provider
            Message = (Limit-WdText ([string]$entry.Message) 300)
        })
    }
    return @($list.ToArray())
}

# Summarizes event records for evidence, limiting size without hiding total count.
function Format-WdEventEvidence {
    param($Records, [string]$Source, [int]$Take = 5)
    $lines = New-Object System.Collections.ArrayList
    [void]$lines.Add("Período: $(Format-WdEventWindow)")
    [void]$lines.Add("Fonte: $Source")
    [void]$lines.Add("Eventos retornados: $(@($Records).Count) (limite: 80 por categoria)")
    if (@($Records).Count -ge 80) { [void]$lines.Add('Limite atingido: podem existir outros eventos no período.') }
    [void]$lines.Add("Amostra exibida: até $Take eventos recentes.")
    $shown = 0
    foreach ($record in @($Records)) {
        if ($null -eq $record) { continue }
        if ($shown -ge $Take) { break }
        $stamp = ""
        if ($record.Time) { $stamp = ([datetime]$record.Time).ToString("yyyy-MM-dd HH:mm:ss") }
        $snippet = [string]$record.Message
        if ($snippet) { $snippet = ($snippet -split "`r?`n")[0] }
        [void]$lines.Add("$stamp | ID $($record.Id) | $snippet")
        $shown++
    }
    return ($lines -join "`n")
}

# Runs an event check and records PASS, WARN, or collection limitation in the module contract.
function Add-WdEventResult {
    param(
        [string]$Module,
        [string]$CheckId,
        [string]$ProviderName,
        [string]$LogName = "System",
        [int]$Id = 0,
        [string]$Subject
    )
    $window = Format-WdEventWindow
    $bucket = Get-WdEvents -LogName $LogName -ProviderName $ProviderName -StartTime $script:WdEventStart -EndTime $script:WdEventEnd -Id $Id -MaxEvents 80
    if ($bucket.Error -and @($bucket.Records).Count -eq 0 -and -not $bucket.Empty) {
        New-WdResult -Module $Module -CheckId $CheckId -Status "COLLECTION_ERROR" -Source $bucket.Source -Evidence ("Período: $window`n$($bucket.Error)") -Interpretation "Não foi possível consultar o log de eventos. Isso é uma falha de coleta, não uma falha confirmada do componente." -Recommendation "Confirme o acesso ao log $LogName e reexecute o módulo. Nenhum evento foi alterado."
        return
    }
    $records = @($bucket.Records)
    $count = $records.Count
    $status = Get-WdEventAssessment -Count $count
    $evidence = Format-WdEventEvidence -Records $records -Source $bucket.Source
    if ($count -eq 0) {
        $interpretation = "Nenhum evento da categoria consultada foi encontrado no período consultado. A ausência de eventos não comprova a saúde do componente."
        $recommendation = "Considere o resultado apenas para a janela consultada. Investigue sintomas não registrados no log."
    }
    elseif ($count -eq 1) {
        $interpretation = "Foi registrado um evento da categoria consultada. Um evento isolado não comprova falha persistente ou física."
        $recommendation = "Analise a data e a mensagem do evento. Procure recorrência antes de substituir hardware ou alterar o sistema."
    }
    else {
        $quantity = [string]$count
        if ($count -ge 80) { $quantity = "pelo menos $count" }
        $interpretation = "Foram encontrados $quantity eventos da categoria no período consultado. A recorrência merece investigação, mas não identifica uma peça defeituosa."
        $recommendation = "Correlacione as datas com reinicializações, atividade de disco e outras verificações. O log não foi limpo e o computador não foi reiniciado."
    }
    New-WdResult -Module $Module -CheckId $CheckId -Status $status -Source $bucket.Source -Evidence $evidence -Interpretation $interpretation -Recommendation $recommendation
}

# Reads the final lines of a large file without loading its full content into memory.
function Read-WdTail {
    param([string]$Path, [int]$MaxBytes = 200000)
    $stream = $null
    try {
        $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $length = [int64]$stream.Length
        $start = [int64]0
        if ($length -gt $MaxBytes) { $start = $length - $MaxBytes }
        if (($start % 2) -ne 0) { $start++ }
        [void]$stream.Seek($start, [System.IO.SeekOrigin]::Begin)
        $count = [int]($length - $start)
        if ($count -le 0) { return "" }
        $buffer = New-Object byte[] $count
        $read = $stream.Read($buffer, 0, $count)
        if ($read -ge 2 -and $buffer[0] -eq 255 -and $buffer[1] -eq 254) {
            return [System.Text.Encoding]::Unicode.GetString($buffer, 0, $read)
        }
        return [System.Text.Encoding]::Default.GetString($buffer, 0, $read)
    }
    finally {
        if ($stream) { $stream.Dispose() }
    }
}

# Runs SFC or DISM sequentially, records the result, and never requests automatic repair.
function Invoke-WdImageCommand {
    param(
        [string]$Module,
        [string]$CheckId,
        [string]$FileName,
        [string]$Arguments,
        [int]$TimeoutSeconds,
        [string]$Kind
    )
    $tool = Get-WdSystemTool $FileName
    if (-not $tool) {
        New-WdResult -Module $Module -CheckId $CheckId -Status "SKIPPED" -Source $FileName -Evidence "$FileName was not found." -Interpretation "A ferramenta nativa não está disponível; a verificação não foi executada." -Recommendation "Esta é uma limitação da plataforma. Nenhum comando de reparo foi utilizado como substituto."
        return
    }
    Write-WdCenteredBlock -Lines @(
        "Executando $FileName $Arguments",
        "Esta verificação não aplica reparos."
    )
    $wdImageTimer = [Diagnostics.Stopwatch]::StartNew()
    $proc = Invoke-WdProcess -FilePath $tool -Arguments $Arguments -TimeoutSeconds $TimeoutSeconds
    $wdImageTimer.Stop()
    $combined = Limit-WdText (($proc.StdOut + "`n" + $proc.StdErr)) 1500
    $evidence = "Command: $FileName $Arguments`nExit code: $($proc.ExitCode)`nTimed out: $($proc.TimedOut)`n$combined"
    if ($Kind -eq "SFC") {
        $assessment = Get-WdSfcAssessment -Text $combined -ExitCode $proc.ExitCode -TimedOut ([bool]$proc.TimedOut) -StartError $proc.Error
        $recommendation = "Consulte C:\Windows\Logs\CBS\CBS.log antes de qualquer reparo. SFC /scannow não foi executado."
    }
    else {
        $assessment = Get-WdDismAssessment -Text $combined -ExitCode $proc.ExitCode -TimedOut ([bool]$proc.TimedOut) -StartError $proc.Error
        $recommendation = "Consulte o log do DISM antes de qualquer reparo. DISM /RestoreHealth não foi executado."
    }
    if ($proc.Error -and $assessment.Status -eq "COLLECTION_ERROR") {
        $evidence = $proc.Error + "`n" + $evidence
    }
    New-WdResult -Module $Module -CheckId $CheckId -Status $assessment.Status -Source $FileName -Evidence $evidence -Interpretation $assessment.Interpretation -Recommendation $recommendation -DurationMs $wdImageTimer.ElapsedMilliseconds
}

<#
.SYNOPSIS
    Verifica arquivos protegidos e o repositório de componentes do Windows.

.DESCRIPTION
    Executa SFC /verifyonly e, quando suportado, DISM /CheckHealth e /ScanHealth de forma
    sequencial. Exige privilégios administrativos e nunca executa reparos como RestoreHealth.
#>
function Invoke-SystemIntegrity {
    $module = "System Integrity"
    $integrityTools = @("sfc.exe")
    if (Test-WdDismSupported) { $integrityTools += "Dism.exe" }
    Add-WdModuleReadiness -Module $module -NativeTools $integrityTools -RequiresAdmin $true
    if (-not $script:WdEnv.IsAdmin) {
        $evidence = "The current session is not elevated."
        $interpretation = "As verificações de arquivos e componentes foram ignoradas porque exigem privilégios administrativos."
        $recommendation = "Abra o PowerShell como administrador e reexecute o módulo. O WDS não eleva privilégios nem repara arquivos automaticamente."
        New-WdResult -Module $module -CheckId "SFC_VERIFYONLY" -Status "SKIPPED" -Source "privilege" -Evidence $evidence -Interpretation $interpretation -Recommendation $recommendation
        New-WdResult -Module $module -CheckId "DISM_CHECKHEALTH" -Status "SKIPPED" -Source "privilege" -Evidence $evidence -Interpretation $interpretation -Recommendation $recommendation
        New-WdResult -Module $module -CheckId "DISM_SCANHEALTH" -Status "SKIPPED" -Source "privilege" -Evidence $evidence -Interpretation $interpretation -Recommendation $recommendation
        return
    }
    Invoke-WdImageCommand -Module $module -CheckId "SFC_VERIFYONLY" -FileName "sfc.exe" -Arguments "/verifyonly" -TimeoutSeconds 1800 -Kind "SFC"
    if (Test-WdDismSupported) {
        Invoke-WdImageCommand -Module $module -CheckId "DISM_CHECKHEALTH" -FileName "Dism.exe" -Arguments "/Online /Cleanup-Image /CheckHealth" -TimeoutSeconds 600 -Kind "DISM"
        Invoke-WdImageCommand -Module $module -CheckId "DISM_SCANHEALTH" -FileName "Dism.exe" -Arguments "/Online /Cleanup-Image /ScanHealth" -TimeoutSeconds 2700 -Kind "DISM"
    }
    else {
        $evidence = "Detected Windows version: $($script:WdEnv.Version)."
        $interpretation = "As verificações do repositório pelo DISM não estão disponíveis nesta versão do Windows."
        $recommendation = "Consulte o resultado do SFC para os arquivos protegidos. Nenhum reparo DISM foi executado."
        New-WdResult -Module $module -CheckId "DISM_CHECKHEALTH" -Status "SKIPPED" -Source "compatibility" -Evidence $evidence -Interpretation $interpretation -Recommendation $recommendation
        New-WdResult -Module $module -CheckId "DISM_SCANHEALTH" -Status "SKIPPED" -Source "compatibility" -Evidence $evidence -Interpretation $interpretation -Recommendation $recommendation
    }
}

<#
.SYNOPSIS
    Lê indicadores conhecidos do Registro sem modificá-lo.

.DESCRIPTION
    Examina identificação do Windows, reinicialização pendente, inicialização, paginação,
    despejo de memória e proxy. Ausência de coleta é registrada separadamente de uma falha.
#>
function Invoke-RegistryInspector {
    $module = "Registry Inspector"
    Add-WdModuleReadiness -Module $module
    $version = Get-WdRegistryValue -Hive "HKLM" -Path "SOFTWARE\Microsoft\Windows NT\CurrentVersion" -Name "ProductName"
    $build = Get-WdRegistryValue -Hive "HKLM" -Path "SOFTWARE\Microsoft\Windows NT\CurrentVersion" -Name "CurrentBuild"
    if ($version.Error) {
        New-WdResult -Module $module -CheckId "REG_WINDOWS_VERSION" -Status "COLLECTION_ERROR" -Source "registry" -Evidence $version.Error -Interpretation "Não foi possível ler a chave de versão do Windows." -Recommendation "Reexecute o módulo. Nenhum valor do Registro foi alterado."
    }
    elseif (-not $version.Found -or -not $build.Found) {
        New-WdResult -Module $module -CheckId "REG_WINDOWS_VERSION" -Status "WARN" -Source "registry" -Evidence "ProductName found: $($version.Found); CurrentBuild found: $($build.Found)." -Interpretation "Um valor conhecido de identificação do Windows está ausente. Chaves desconhecidas não foram consideradas falhas." -Recommendation "Compare com o sistema instalado antes de editar o Registro manualmente."
    }
    else {
        $registryBuild = Format-WdRegistryData $build.Value
        $wmiBuild = [string]$script:WdEnv.Build
        $evidence = "ProductName: $(Format-WdRegistryData $version.Value)`nCurrentBuild: $registryBuild`nWMI build: $wmiBuild"
        if ($wmiBuild -and $registryBuild -ne $wmiBuild) {
            New-WdResult -Module $module -CheckId "REG_WINDOWS_VERSION" -Status "WARN" -Source "registry" -Evidence $evidence -Interpretation "A build do Registro difere da build informada pelo WMI." -Recommendation "Confirme a build do sistema em execução antes de utilizá-la como referência."
        }
        else {
            New-WdResult -Module $module -CheckId "REG_WINDOWS_VERSION" -Status "PASS" -Source "registry" -Evidence $evidence -Interpretation "Os valores de identificação conhecidos estão presentes e coincidem com a build do WMI quando disponível." -Recommendation "Esta comparação não indica necessidade de alterar o Registro."
        }
    }

    $pendingParts = New-Object System.Collections.ArrayList
    $rename = Get-WdRegistryValue -Hive "HKLM" -Path "SYSTEM\CurrentControlSet\Control\Session Manager" -Name "PendingFileRenameOperations"
    if ($rename.Error) { [void]$pendingParts.Add("PendingFileRenameOperations could not be read: $($rename.Error)") }
    elseif ($rename.Found -and (Format-WdRegistryData $rename.Value)) { [void]$pendingParts.Add("PendingFileRenameOperations is present.") }
    $rebootPending = Test-WdRegistryKey -Hive "HKLM" -Path "SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"
    $rebootRequired = Test-WdRegistryKey -Hive "HKLM" -Path "SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"
    if ($rebootPending) { [void]$pendingParts.Add("Component Based Servicing RebootPending key exists.") }
    if ($rebootRequired) { [void]$pendingParts.Add("Windows Update RebootRequired key exists.") }
    if ($pendingParts.Count -gt 0) {
        New-WdResult -Module $module -CheckId "REG_REBOOT_PENDING" -Status "WARN" -Source "registry" -Evidence ($pendingParts -join "`n") -Interpretation "O Windows possui um marcador de operação de arquivo ou reinicialização pendente. O marcador não identifica sua causa." -Recommendation "Conclua ou descarte a operação pelo recurso do Windows que a originou. O WDS não reiniciou o computador nem apagou o valor."
    }
    else {
        New-WdResult -Module $module -CheckId "REG_REBOOT_PENDING" -Status "PASS" -Source "registry" -Evidence "No PendingFileRenameOperations value, CBS RebootPending key, or Windows Update RebootRequired key was found." -Interpretation "Os marcadores conhecidos de reinicialização estão ausentes. Isso não prova que todas as operações de manutenção terminaram." -Recommendation "O WDS não solicitou reinicialização."
    }

    $boot = Get-WdRegistryValue -Hive "HKLM" -Path "SYSTEM\CurrentControlSet\Control\Session Manager" -Name "BootExecute"
    $bootText = Format-WdRegistryData $boot.Value
    if ($boot.Error) {
        New-WdResult -Module $module -CheckId "REG_BOOT_EXECUTE" -Status "COLLECTION_ERROR" -Source "registry" -Evidence $boot.Error -Interpretation "Não foi possível ler BootExecute." -Recommendation "Tente a leitura novamente. O valor não foi alterado."
    }
    elseif (-not $boot.Found -or $bootText -notmatch '(?i)autocheck') {
        New-WdResult -Module $module -CheckId "REG_BOOT_EXECUTE" -Status "WARN" -Source "registry" -Evidence "BootExecute: $bootText" -Interpretation "A entrada autocheck esperada não foi encontrada em BootExecute." -Recommendation "Compare o valor com uma referência válida do Windows antes de alterá-lo."
    }
    else {
        New-WdResult -Module $module -CheckId "REG_BOOT_EXECUTE" -Status "PASS" -Source "registry" -Evidence "BootExecute: $bootText" -Interpretation "BootExecute contém a entrada autocheck esperada." -Recommendation "Não há indicação de alteração de BootExecute."
    }

    $page = Get-WdRegistryValue -Hive "HKLM" -Path "SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" -Name "PagingFiles"
    $pageText = Format-WdRegistryData $page.Value
    if ($page.Error) {
        New-WdResult -Module $module -CheckId "REG_PAGEFILE" -Status "COLLECTION_ERROR" -Source "registry" -Evidence $page.Error -Interpretation "Não foi possível ler a configuração do arquivo de paginação." -Recommendation "Tente novamente. O arquivo de paginação não foi alterado."
    }
    elseif (-not $page.Found -or -not $pageText.Trim()) {
        New-WdResult -Module $module -CheckId "REG_PAGEFILE" -Status "WARN" -Source "registry" -Evidence "PagingFiles is missing or empty." -Interpretation "Não há arquivo de paginação configurado no valor conhecido do Registro. Isso pode ser intencional." -Recommendation "Confirme se o sistema deve operar sem arquivo de paginação. Nenhum foi criado."
    }
    else {
        New-WdResult -Module $module -CheckId "REG_PAGEFILE" -Status "PASS" -Source "registry" -Evidence "PagingFiles: $pageText" -Interpretation "Existe configuração de arquivo de paginação. O tamanho não foi avaliado como ideal ou insuficiente." -Recommendation "Nenhuma configuração de gerenciamento de memória foi alterada."
    }

    $crash = Get-WdRegistryValue -Hive "HKLM" -Path "SYSTEM\CurrentControlSet\Control\CrashControl" -Name "CrashDumpEnabled"
    if ($crash.Error) {
        New-WdResult -Module $module -CheckId "REG_CRASH_CONTROL" -Status "COLLECTION_ERROR" -Source "registry" -Evidence $crash.Error -Interpretation "Não foi possível ler as configurações de despejo de memória." -Recommendation "Tente novamente. As configurações de despejo não foram alteradas."
    }
    elseif (-not $crash.Found) {
        New-WdResult -Module $module -CheckId "REG_CRASH_CONTROL" -Status "WARN" -Source "registry" -Evidence "CrashDumpEnabled was not found." -Interpretation "O valor conhecido de despejo de memória está ausente." -Recommendation "Compare CrashControl com um sistema de referência antes de criar uma configuração."
    }
    else {
        New-WdResult -Module $module -CheckId "REG_CRASH_CONTROL" -Status "PASS" -Source "registry" -Evidence "CrashDumpEnabled: $(Format-WdRegistryData $crash.Value)" -Interpretation "O modo de despejo foi lido. Despejo desabilitado pode ser uma escolha de configuração, não uma falha." -Recommendation "Nenhuma configuração de despejo foi alterada."
    }

    $proxy = Get-WdRegistryValue -Hive "HKCU" -Path "Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyEnable"
    $proxyServer = Get-WdRegistryValue -Hive "HKCU" -Path "Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyServer"
    $proxyOn = $false
    if ($proxy.Found -and [string]$proxy.Value -eq "1") { $proxyOn = $true }
    $proxyEvidence = "ProxyEnable: $(Format-WdRegistryData $proxy.Value)`nProxyServer: $(Format-WdRegistryData $proxyServer.Value)"
    if ($proxy.Error) {
        New-WdResult -Module $module -CheckId "REG_PROXY" -Status "INCONCLUSIVE" -Source "registry" -Evidence $proxy.Error -Interpretation "Não foi possível ler o proxy do usuário atual; seu efeito nos testes de rede é desconhecido." -Recommendation "Os resultados de rede ainda podem ser válidos. O proxy não foi alterado."
    }
    elseif ($proxyOn) {
        New-WdResult -Module $module -CheckId "REG_PROXY" -Status "WARN" -Source "registry" -Evidence $proxyEvidence -Interpretation "Há um proxy habilitado para o usuário. Resultados HTTP podem ser afetados pelo proxy, certificado ou política." -Recommendation "Considere o proxy ao interpretar HTTPS. Nenhuma configuração de proxy foi alterada."
    }
    else {
        New-WdResult -Module $module -CheckId "REG_PROXY" -Status "PASS" -Source "registry" -Evidence $proxyEvidence -Interpretation "O indicador de proxy do usuário atual não está habilitado." -Recommendation "Nenhuma configuração de proxy foi alterada."
    }

    $rootInfo = Get-WdRegistryRoot "HKLM"
    $aclKey = $null
    try {
        $aclKey = $rootInfo.Key.OpenSubKey("SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        if (-not $aclKey) {
            New-WdResult -Module $module -CheckId "REG_KEY_PERMISSIONS" -Status "INCONCLUSIVE" -Source "registry" -Evidence "The CurrentVersion key could not be opened for an ACL read." -Interpretation "As permissões não foram verificadas." -Recommendation "Tente em uma sessão com acesso à chave. Nenhuma permissão foi alterada."
        }
        else {
            $acl = $aclKey.GetAccessControl()
            $owner = [string]$acl.GetOwner([System.Security.Principal.NTAccount])
            New-WdResult -Module $module -CheckId "REG_KEY_PERMISSIONS" -Status "PASS" -Source "registry" -Evidence "Key: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`nOwner: $owner" -Interpretation "A ACL pôde ser lida. As entradas individuais não foram classificadas como corretas ou incorretas." -Recommendation "Nenhuma permissão foi alterada."
        }
    }
    catch {
        New-WdResult -Module $module -CheckId "REG_KEY_PERMISSIONS" -Status "INCONCLUSIVE" -Source "registry" -Evidence $_.Exception.Message -Interpretation "Não foi possível ler a ACL da chave. Isso limita a avaliação e não comprova uma falha do Registro." -Recommendation "Tente novamente com permissão de leitura da ACL. Nenhuma entrada foi alterada."
    }
    finally {
        if ($aclKey) { $aclKey.Close() }
        if ($rootInfo.Close -and $rootInfo.Key) { $rootInfo.Key.Close() }
    }
}

<#
.SYNOPSIS
    Analisa eventos relevantes na janela de tempo escolhida pelo usuário.

.DESCRIPTION
    Consulta desligamentos inesperados, erros de disco, erros WHEA, erros de aplicativo e
    falhas de serviço. Não encontrar eventos no período é uma conclusão válida, não um erro de coleta.
#>
function Invoke-EventAnalyzer {
    $module = "Event Analyzer"
    Add-WdModuleReadiness -Module $module -AnyCmdlets @("Get-WinEvent", "Get-EventLog")
    Add-WdEventResult -Module $module -CheckId "EVENT_SERVICE_CONTROL" -ProviderName "Service Control Manager" -Subject "Service Control Manager error records"
    Add-WdEventResult -Module $module -CheckId "EVENT_DISK" -ProviderName "disk" -Subject "disk error records"
    Add-WdEventResult -Module $module -CheckId "EVENT_WHEA" -ProviderName "Microsoft-Windows-WHEA-Logger" -Subject "hardware-error (WHEA) records"
    Add-WdEventResult -Module $module -CheckId "EVENT_KERNEL_POWER" -ProviderName "Microsoft-Windows-Kernel-Power" -Id 41 -Subject "unexpected-shutdown (Kernel-Power 41) records"
    Add-WdEventResult -Module $module -CheckId "EVENT_APPLICATION" -ProviderName "Application Error" -LogName "Application" -Subject "application error records"
}

<#
.SYNOPSIS
    Inspeciona dispositivos Plug and Play, assinatura de drivers e registros de instalação.

.DESCRIPTION
    A verificação relata códigos de erro de dispositivos e dados disponíveis no SetupAPI. Ela não
    instala, atualiza, remove nem reverte drivers.
#>
function Invoke-DriverInspector {
    $module = "Driver & Device Inspector"
    Add-WdModuleReadiness -Module $module -AnyCmdlets @("Get-CimInstance", "Get-WmiObject")
    Write-WdCenteredBlock -Lines @("Enumerando dispositivos Plug and Play...")
    $devices = Get-WdWmi -ClassName "Win32_PnPEntity"
    if ($devices.Error -and $devices.Items.Count -eq 0) {
        New-WdResult -Module $module -CheckId "DEVICE_ENUMERATION" -Status "COLLECTION_ERROR" -Source $devices.Source -Evidence $devices.Error -Interpretation "O inventário de dispositivos falhou; o estado dos drivers não foi avaliado." -Recommendation "Reexecute o módulo. Nenhum dispositivo ou driver foi alterado."
        return
    }
    $total = $devices.Items.Count
    New-WdResult -Module $module -CheckId "DEVICE_ENUMERATION" -Status "PASS" -Source $devices.Source -Evidence "Devices enumerated: $total" -Interpretation "O inventário Plug and Play foi concluído. A quantidade não certifica todos os dispositivos." -Recommendation "Consulte os códigos de erro dos dispositivos sinalizados pelo Windows."

    $grouped = New-Object System.Collections.ArrayList
    $problemIndex = 0
    foreach ($device in @($devices.Items)) {
        $code = [string]$device.ConfigManagerErrorCode
        if ($code -eq "" -or $code -eq "0") { continue }
        $name = [string]$device.Name
        if (-not $name) { $name = [string]$device.Description }
        $evidence = "Device: $name`nDeviceID: $($device.DeviceID)`nConfigManagerErrorCode: $code`nStatus: $($device.Status)"
        if ($script:WdFailDeviceCodes.ContainsKey($code)) {
            $problemIndex++
            $checkId = "DEVICE_DRIVER_STATUS"
            if ($problemIndex -gt 1) { $checkId = "DEVICE_DRIVER_STATUS_{0:00}" -f $problemIndex }
            $meaning = $script:WdFailDeviceCodes[$code]
            New-WdResult -Module $module -CheckId $checkId -Status "FAIL" -Source $devices.Source -Evidence ($evidence + "`n" + $meaning) -Interpretation $meaning -Recommendation "Identifique o hardware e avalie a instalação ou reativação do driver apropriado. Nenhum driver foi instalado."
        }
        elseif ($script:WdWarnDeviceCodes.ContainsKey($code)) {
            $problemIndex++
            $checkId = "DEVICE_DRIVER_STATUS"
            if ($problemIndex -gt 1) { $checkId = "DEVICE_DRIVER_STATUS_{0:00}" -f $problemIndex }
            $meaning = $script:WdWarnDeviceCodes[$code]
            $recommendation = "Confirme se o estado desabilitado ou pendente é intencional. Nenhum dispositivo foi ativado."
            if ($code -eq "14") { $recommendation = "O Windows pode exigir reinicialização. O WDS não reiniciou o computador." }
            New-WdResult -Module $module -CheckId $checkId -Status "WARN" -Source $devices.Source -Evidence ($evidence + "`n" + $meaning) -Interpretation $meaning -Recommendation $recommendation
        }
        else {
            [void]$grouped.Add("$name | code $code | $($device.Status)")
        }
    }
    if ($problemIndex -eq 0 -and $grouped.Count -eq 0) {
        New-WdResult -Module $module -CheckId "DEVICE_DRIVER_STATUS" -Status "PASS" -Source $devices.Source -Evidence "No Plug and Play device reported a non-zero ConfigManager error code." -Interpretation "Os dispositivos enumerados não reportaram código de erro de configuração. Isso não comprova a integridade elétrica de cada dispositivo." -Recommendation "A consulta de códigos de erro não indica alteração de driver."
    }
    if ($grouped.Count -gt 0) {
        $shown = @($grouped.ToArray())
        if ($shown.Count -gt 20) { $shown = $shown[0..19] }
        New-WdResult -Module $module -CheckId "DEVICE_OTHER_CODES" -Status "WARN" -Source $devices.Source -Evidence (($grouped.Count.ToString() + " device(s) reported other non-zero codes.`n") + ($shown -join "`n")) -Interpretation "O Windows reportou outros códigos de dispositivo. Eles não confirmam isoladamente a ausência de driver." -Recommendation "Inspecione os dispositivos listados individualmente. Nenhum estado foi alterado."
    }

    Write-WdCenteredBlock -Lines @("Coletando informações de assinatura dos drivers...")
    $signed = Get-WdWmi -ClassName "Win32_PnPSignedDriver"
    if ($signed.Error -and $signed.Items.Count -eq 0) {
        New-WdResult -Module $module -CheckId "DRIVER_SIGNATURE" -Status "INCONCLUSIVE" -Source $signed.Source -Evidence $signed.Error -Interpretation "Os dados de assinatura não estavam disponíveis. Sua ausência não prova que um driver esteja sem assinatura." -Recommendation "Tente novamente ou analise as assinaturas no repositório de drivers. Nenhum driver foi alterado."
    }
    else {
        $unsigned = New-Object System.Collections.ArrayList
        foreach ($driver in @($signed.Items)) {
            if ($null -eq $driver.IsSigned) { continue }
            if ([bool]$driver.IsSigned) { continue }
            $driverName = [string]$driver.DeviceName
            if (-not $driverName) { $driverName = [string]$driver.FriendlyName }
            if (-not $driverName) { continue }
            [void]$unsigned.Add("$driverName | $($driver.DriverVersion) | $($driver.Signer)")
        }
        if ($unsigned.Count -eq 0) {
            New-WdResult -Module $module -CheckId "DRIVER_SIGNATURE" -Status "PASS" -Source $signed.Source -Evidence "Signed-driver records inspected: $($signed.Items.Count)." -Interpretation "Nenhum registro de driver sem assinatura foi retornado pela consulta. Isso não certifica o hardware." -Recommendation "Nenhum driver foi instalado ou removido."
        }
        else {
            $shownUnsigned = @($unsigned.ToArray())
            if ($shownUnsigned.Count -gt 15) { $shownUnsigned = $shownUnsigned[0..14] }
            New-WdResult -Module $module -CheckId "DRIVER_SIGNATURE" -Status "WARN" -Source $signed.Source -Evidence ("Unsigned records: $($unsigned.Count)`n" + ($shownUnsigned -join "`n")) -Interpretation "Pelo menos um dispositivo reportou driver sem assinatura. Isso não comprova mau funcionamento." -Recommendation "Confirme o fornecedor e a política de assinatura de teste do Windows antes de substituir o driver. Nenhum driver foi removido."
        }
    }

    $setupLog = Join-Path $env:SystemRoot "INF\setupapi.dev.log"
    $window = Format-WdEventWindow
    if (-not (Test-Path -LiteralPath $setupLog)) {
        New-WdResult -Module $module -CheckId "SETUPAPI_LOG" -Status "INCONCLUSIVE" -Source "setupapi.dev.log" -Evidence "Período: $window`nsetupapi.dev.log não encontrado." -Interpretation "O histórico de instalação do SetupAPI não estava disponível." -Recommendation "Esta limitação não indica falha de instalação. Nenhum log foi alterado."
    }
    else {
        $scan = Get-WdSetupApiPeriod -Path $setupLog -StartTime $script:WdEventStart -EndTime $script:WdEventEnd
        $lines = New-Object System.Collections.ArrayList
        [void]$lines.Add("Período: $window")
        [void]$lines.Add('Critério: data de início da seção de instalação; os marcadores não têm necessariamente horário individual.')
        [void]$lines.Add('Fonte: apenas o arquivo atual setupapi.dev.log; arquivos rotacionados não são consultados.')
        [void]$lines.Add("Seções datadas no período: $($scan.SectionsInPeriod)")
        [void]$lines.Add("Marcadores de erro nas seções selecionadas: $($scan.MarkerCount)")
        [void]$lines.Add("Marcadores sem data de seção reconhecida: $($scan.UndatedMarkers) (não atribuídos ao período)")
        if ($scan.OldestStart) { [void]$lines.Add("Seção datada mais antiga no arquivo: $($scan.OldestStart.ToString('dd/MM/yyyy HH:mm:ss'))") }
        if ($scan.NewestStart) { [void]$lines.Add("Seção datada mais recente no arquivo: $($scan.NewestStart.ToString('dd/MM/yyyy HH:mm:ss'))") }
        if ($scan.OldestStart -and $scan.OldestStart -gt $script:WdEventStart) { [void]$lines.Add('Limitação: a seção datada mais antiga é posterior ao início solicitado; não há garantia de cobertura integral.') }
        if ($scan.Samples.Count -gt 0) { [void]$lines.Add('Amostra: até 8 marcadores das seções selecionadas, na ordem do arquivo.'); foreach ($sample in $scan.Samples) { [void]$lines.Add($sample) } }
        $status = 'PASS'
        $interpretation = 'Nenhum marcador de erro encontrado nas seções datadas selecionadas do arquivo disponível. Isso não comprova a integridade dos drivers.'
        if ($scan.Error) {
            $status = 'COLLECTION_ERROR'
            [void]$lines.Add("Erro de leitura: $($scan.Error)")
            $interpretation = 'Não foi possível concluir a leitura do SetupAPI. As contagens podem estar incompletas.'
        }
        elseif ($scan.MarkerCount -gt 0) {
            $status = 'WARN'
            $interpretation = 'O SetupAPI registrou marcadores de erro nas seções de instalação iniciadas no período. Podem ser tentativas antigas ou repetidas e não determinam o estado atual do dispositivo.'
        }
        elseif ($scan.SectionsInPeriod -eq 0 -or $scan.UndatedMarkers -gt 0 -or ($scan.OldestStart -and $scan.OldestStart -gt $script:WdEventStart)) {
            $status = 'INCONCLUSIVE'
            $interpretation = 'Não há evidência datada suficiente para concluir sobre a janela solicitada. Isso não indica falha de instalação.'
        }
        New-WdResult -Module $module -CheckId "SETUPAPI_LOG" -Status $status -Source "setupapi.dev.log" -Evidence ($lines -join "`n") -Interpretation $interpretation -Recommendation 'Correlacione as seções de instalação com os códigos atuais dos dispositivos. Nenhum log foi alterado.'
    }
}

# Examines setupapi.dev.log sections in the selected window without assuming the file contains complete history.
function Get-WdSetupApiPeriod {
    param([string]$Path, [datetime]$StartTime, [datetime]$EndTime)
    $result = @{
        SectionsInPeriod = 0; MarkerCount = 0; UndatedMarkers = 0
        OldestStart = $null; NewestStart = $null; Samples = @(); Error = $null
    }
    $stream = $null
    $reader = $null
    $sectionStart = $null
    $inPeriod = $false
    $samples = New-Object System.Collections.ArrayList
    try {
        $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::Default, $true)
        while ($null -ne ($line = $reader.ReadLine())) {
            # New/closed sections must not inherit the timestamp of another section.
            if ($line -match '^\s*>>>\s*\[' -or $line -match '^\s*<<<\s*Section end') {
                $sectionStart = $null
                $inPeriod = $false
            }
            if ($line -match '^\s*>>>\s*Section start\s+(.*)$') {
                $sectionStart = $null
                $inPeriod = $false
                $stamp = $Matches[1].Trim()
                $parsed = [datetime]::MinValue
                $formats = [string[]]@('yyyy/MM/dd HH:mm:ss.FFFFFFF','yyyy/MM/dd HH:mm:ss','yyyy/MM/dd H:mm:ss.FFFFFFF','yyyy/MM/dd H:mm:ss')
                if ([datetime]::TryParseExact($stamp, $formats, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) {
                    $sectionStart = $parsed
                    if ($null -eq $result.OldestStart -or $parsed -lt $result.OldestStart) { $result.OldestStart = $parsed }
                    if ($null -eq $result.NewestStart -or $parsed -gt $result.NewestStart) { $result.NewestStart = $parsed }
                    $inPeriod = ($parsed -ge $StartTime -and $parsed -le $EndTime)
                    if ($inPeriod) { $result.SectionsInPeriod++ }
                }
                continue
            }
            if ($line -notmatch '^\s*!!!') { continue }
            if ($null -eq $sectionStart) { $result.UndatedMarkers++; continue }
            if (-not $inPeriod) { continue }
            $result.MarkerCount++
            if ($samples.Count -ge 8) { $samples.RemoveAt(0) }
            [void]$samples.Add(('[Seção: {0:yyyy-MM-dd HH:mm:ss}] {1}' -f $sectionStart, $line.Trim()))
        }
    }
    catch { $result.Error = $_.Exception.Message }
    finally {
        if ($reader) { $reader.Dispose() }
        if ($stream) { $stream.Dispose() }
    }
    $result.Samples = @($samples.ToArray())
    return $result
}

# Converts storage-provider reported health into diagnostic classification.
function Get-WdStorageHealthAssessment {
    param($ProviderStatus, $DriveStatus)
    $rank = "INCONCLUSIVE"
    if ($ProviderStatus -eq "Healthy") { $rank = "PASS" }
    if ($DriveStatus -eq "Warning" -or ($DriveStatus -and $DriveStatus -ne "OK" -and $DriveStatus -ne "Pred Fail" -and $DriveStatus -ne "Healthy")) { $rank = "WARN" }
    if ($ProviderStatus -eq "Warning") { $rank = "WARN" }
    if ($ProviderStatus -eq "Unhealthy" -or $DriveStatus -eq "Pred Fail") { $rank = "FAIL" }
    return $rank
}

<#
.SYNOPSIS
    Coleta inventário, capacidade livre e informações de saúde disponíveis das unidades.

.DESCRIPTION
    Os limites de capacidade são classificados pelo percentual de espaço livre. Informações de
    saúde dependem dos dados que o driver e o firmware expõem ao Windows; não há reparo de disco.
#>
function Invoke-StorageInspector {
    $module = "Storage Inspector"
    Add-WdModuleReadiness -Module $module -AnyCmdlets @("Get-CimInstance", "Get-WmiObject")
    $drives = Get-WdWmi -ClassName "Win32_DiskDrive"
    $volumes = Get-WdWmi -ClassName "Win32_LogicalDisk" -Filter "DriveType=3"
    if ($drives.Error -and $drives.Items.Count -eq 0) {
        New-WdResult -Module $module -CheckId "STORAGE_INVENTORY" -Status "COLLECTION_ERROR" -Source $drives.Source -Evidence $drives.Error -Interpretation "Não foi possível coletar o inventário de discos." -Recommendation "Reexecute o módulo. Nenhum disco foi montado, formatado ou reparado."
    }
    else {
        $lines = New-Object System.Collections.ArrayList
        $worst = "PASS"
        foreach ($drive in @($drives.Items)) {
            $status = [string]$drive.Status
            [void]$lines.Add("$($drive.Model) | $($drive.InterfaceType) | $(Format-WdBytes $drive.Size) | status $status")
            if ($status -eq "Pred Fail") { $worst = "FAIL" }
            elseif ($status -and $status -ne "OK" -and $worst -ne "FAIL") { $worst = "WARN" }
        }
        $interpretation = "A identificação dos discos foi coletada. O estado OK não equivale a uma certificação SMART."
        if ($worst -eq "FAIL") { $interpretation = "O Windows reportou previsão de falha de disco. Nenhum disco foi alterado." }
        elseif ($worst -eq "WARN") { $interpretation = "O Windows reportou estado de disco diferente de OK. Isso não constitui avaliação física completa." }
        New-WdResult -Module $module -CheckId "STORAGE_INVENTORY" -Status $worst -Source $drives.Source -Evidence ($lines -join "`n") -Interpretation $interpretation -Recommendation "Mantenha backup antes de qualquer intervenção no disco. Nenhum disco foi inicializado ou reparado."
    }

    if ($volumes.Error -and $volumes.Items.Count -eq 0) {
        New-WdResult -Module $module -CheckId "STORAGE_CAPACITY" -Status "COLLECTION_ERROR" -Source $volumes.Source -Evidence $volumes.Error -Interpretation "Não foi possível coletar a capacidade dos volumes." -Recommendation "Reexecute o módulo. Nenhum arquivo foi excluído."
    }
    elseif ($volumes.Items.Count -eq 0) {
        New-WdResult -Module $module -CheckId "STORAGE_CAPACITY" -Status "INCONCLUSIVE" -Source $volumes.Source -Evidence "No fixed volumes were returned." -Interpretation "Não foi possível avaliar espaço livre sem um volume fixo." -Recommendation "Confirme se o disco está visível ao Windows. Nenhum volume foi alterado."
    }
    else {
        $lines = New-Object System.Collections.ArrayList
        $worst = "PASS"
        foreach ($volume in @($volumes.Items)) {
            $size = [double]$volume.Size
            $free = [double]$volume.FreeSpace
            $percent = 0
            if ($size -gt 0) { $percent = [Math]::Round(($free / $size) * 100, 1) }
            $assessment = "INCONCLUSIVE"
            if ($size -gt 0) { $assessment = Get-WdFreeSpaceAssessment -FreePercent $percent }
            if ($assessment -eq "FAIL") { $worst = "FAIL" }
            elseif ($assessment -eq "WARN" -and $worst -ne "FAIL") { $worst = "WARN" }
            [void]$lines.Add("$($volume.DeviceID) $($volume.FileSystem) | free $(Format-WdBytes $volume.FreeSpace) of $(Format-WdBytes $volume.Size) ($percent%) | $assessment")
        }
        $interpretation = "O espaço livre dos volumes fixos foi medido. Espaço baixo é uma condição de capacidade, não falha física."
        if ($worst -eq "FAIL") { $interpretation = "Pelo menos um volume fixo tem menos de 5% de espaço livre. Isso confirma espaço insuficiente, não falha física do disco." }
        elseif ($worst -eq "WARN") { $interpretation = "Pelo menos um volume fixo tem menos de 15% de espaço livre." }
        New-WdResult -Module $module -CheckId "STORAGE_CAPACITY" -Status $worst -Source $volumes.Source -Evidence ($lines -join "`n") -Interpretation $interpretation -Recommendation "Libere espaço apenas se decidir remover arquivos. O WDS não excluiu dados."
    }

    $health = Get-WdWmi -ClassName "MSFT_PhysicalDisk" -Namespace "root\microsoft\windows\storage"
    $provider = ""
    $healthEvidence = New-Object System.Collections.ArrayList
    if ($health.Error -and $health.Items.Count -eq 0) {
        [void]$healthEvidence.Add("Storage provider: $($health.Error)")
    }
    else {
        foreach ($disk in @($health.Items)) {
            $healthName = [string]$disk.HealthStatus
            switch ($healthName) {
                "0" { $healthName = "Healthy" }
                "1" { $healthName = "Warning" }
                "2" { $healthName = "Unhealthy" }
            }
            if ($healthName -eq "Healthy" -or $healthName -eq "Warning" -or $healthName -eq "Unhealthy") {
                if (-not $provider -or $provider -eq "Healthy") { $provider = $healthName }
                if ($healthName -eq "Warning" -and $provider -ne "Unhealthy") { $provider = "Warning" }
                if ($healthName -eq "Unhealthy") { $provider = "Unhealthy" }
            }
            [void]$healthEvidence.Add("$($disk.FriendlyName) | health $healthName | media $($disk.MediaType)")
        }
    }
    $driveStatus = ""
    if ($drives.Items.Count -gt 0) {
        foreach ($drive in @($drives.Items)) {
            $candidate = [string]$drive.Status
            if ($candidate -eq "Pred Fail") { $driveStatus = "Pred Fail" }
            elseif ($candidate -and $candidate -ne "OK" -and $driveStatus -ne "Pred Fail") { $driveStatus = $candidate }
            elseif ($candidate -eq "OK" -and -not $driveStatus) { $driveStatus = "OK" }
        }
    }
    $healthStatus = Get-WdStorageHealthAssessment -ProviderStatus $provider -DriveStatus $driveStatus
    if ($health.Error -and -not $provider -and $driveStatus -ne "Pred Fail" -and ($driveStatus -eq "" -or $driveStatus -eq "OK")) {
        $healthStatus = "INCONCLUSIVE"
    }
    if ($healthEvidence.Count -eq 0) { [void]$healthEvidence.Add("No storage-provider health record was returned.") }
    [void]$healthEvidence.Add("Win32_DiskDrive status observed: $driveStatus")
    $healthInterpretation = "O dispositivo ou o Windows não forneceu dados suficientes para concluir que o disco está fisicamente saudável."
    if ($healthStatus -eq "PASS") { $healthInterpretation = "O provedor de armazenamento do Windows reportou disco saudável. É evidência do provedor, não teste físico de laboratório." }
    if ($healthStatus -eq "WARN") { $healthInterpretation = "O provedor ou o estado de disco do Windows indicou atenção. O componente afetado não foi identificado além desse estado." }
    if ($healthStatus -eq "FAIL") { $healthInterpretation = "O Windows reportou disco não saudável ou previsão de falha. Nenhum disco foi colocado offline." }
    New-WdResult -Module $module -CheckId "STORAGE_HEALTH" -Status $healthStatus -Source "MSFT_PhysicalDisk" -Evidence ($healthEvidence -join "`n") -Interpretation $healthInterpretation -Recommendation "Não considere a ausência de dados SMART ou do provedor como comprovação de saúde. Nenhum comando de gravação em disco foi utilizado."

    Add-WdEventResult -Module $module -CheckId "STORAGE_DISK_EVENTS" -ProviderName "disk" -Subject "disk error records"
}

# Collects one adapter snapshot to keep all network checks consistent during the run.
function Get-WdNetworkSnapshot {
    if ($null -ne $script:WdNetSnapshot) { return $script:WdNetSnapshot }
    $adapters = Get-WdWmi -ClassName "Win32_NetworkAdapter"
    $configs = Get-WdWmi -ClassName "Win32_NetworkAdapterConfiguration"
    $snapshot = @{
        Error = $adapters.Error
        Source = $adapters.Source
        Adapters = @()
    }
    $configByIndex = @{}
    foreach ($config in @($configs.Items)) {
        $configByIndex[[string]$config.Index] = $config
    }
    $list = New-Object System.Collections.ArrayList
    foreach ($nic in @($adapters.Items)) {
        $config = $null
        $key = [string]$nic.Index
        if ($configByIndex.ContainsKey($key)) { $config = $configByIndex[$key] }
        $link = "Other"
        if ([string]$nic.NetConnectionStatus -eq "2") { $link = "Connected" }
        elseif ([string]$nic.NetConnectionStatus -eq "0" -or [string]$nic.NetConnectionStatus -eq "7") { $link = "Disconnected" }
        $addresses = @()
        $subnets = @()
        $gateways = @()
        $dnsServers = @()
        $enabled = $false
        $dhcp = $false
        if ($config) {
            $enabled = [bool]$config.IPEnabled
            $addresses = @(ConvertTo-WdStringList $config.IPAddress)
            $subnets = @(ConvertTo-WdStringList $config.IPSubnet)
            $gateways = @(ConvertTo-WdStringList $config.DefaultIPGateway)
            $dnsServers = @(ConvertTo-WdStringList $config.DNSServerSearchOrder)
            $dhcp = [bool]$config.DHCPEnabled
        }
        if (-not $enabled -and $link -ne "Connected") { continue }
        $apipa = $false
        $routable = $false
        foreach ($address in $addresses) {
            if (Test-WdApipaAddress $address) { $apipa = $true }
            elseif ($address -notmatch '^127\.' -and $address -notmatch '^(?i)fe80:') { $routable = $true }
        }
        $name = [string]$nic.NetConnectionID
        if (-not $name) { $name = [string]$nic.Name }
        [void]$list.Add(@{
            Name = $name
            Description = [string]$nic.Name
            Mac = [string]$nic.MACAddress
            Link = $link
            IpEnabled = $enabled
            Addresses = $addresses
            Subnets = $subnets
            Gateways = $gateways
            DnsServers = $dnsServers
            Dhcp = $dhcp
            Apipa = $apipa
            Routable = $routable
        })
    }
    $snapshot.Adapters = @($list.ToArray())
    $script:WdNetSnapshot = $snapshot
    return $snapshot
}

# Formats adapter, address, gateway, and DNS data into readable network evidence.
function Format-WdAdapterEvidence {
    param($Adapter)
    $dhcpText = "no"
    if ($Adapter.Dhcp) { $dhcpText = "yes" }
    return @(
        "Name: $($Adapter.Name)",
        "Description: $($Adapter.Description)",
        "Link: $($Adapter.Link)",
        "MAC: $($Adapter.Mac)",
        "DHCP: $dhcpText",
        "Addresses: $([string]($Adapter.Addresses -join ', '))",
        "Gateways: $([string]($Adapter.Gateways -join ', '))",
        "DNS: $([string]($Adapter.DnsServers -join ', '))"
    ) -join "`n"
}

# Selects the first usable IPv4 gateway from the network snapshot.
function Get-WdPrimaryGateway {
    param($Snapshot)
    foreach ($adapter in @($Snapshot.Adapters)) {
        if ($adapter.Link -eq "Connected" -and $adapter.Routable) {
            foreach ($gateway in @($adapter.Gateways)) {
                if (Test-WdIPv4 $gateway) { return $gateway }
            }
        }
    }
    foreach ($adapter in @($Snapshot.Adapters)) {
        foreach ($gateway in @($adapter.Gateways)) {
            if (Test-WdIPv4 $gateway) { return $gateway }
        }
    }
    return $null
}

# Converts IPv4 to an unsigned integer for subnet comparisons.
function Convert-WdIPv4ToNumber {
    param([string]$Value)
    if (-not (Test-WdIPv4 $Value)) { return $null }
    $number = [uint64]0
    foreach ($part in $Value.Split(".")) {
        $number = ($number -shl 8) + [uint64][int]$part
    }
    return $number
}

# Checks whether two IPv4 addresses belong to the same subnet according to the supplied mask.
function Test-WdSameIPv4Subnet {
    param([string]$First, [string]$Second, [string]$Mask)
    $firstNumber = Convert-WdIPv4ToNumber $First
    $secondNumber = Convert-WdIPv4ToNumber $Second
    $maskNumber = Convert-WdIPv4ToNumber $Mask
    if ($null -eq $firstNumber -or $null -eq $secondNumber -or $null -eq $maskNumber) { return $false }
    if ($maskNumber -eq [uint64]0) { return $false }
    return (($firstNumber -band $maskNumber) -eq ($secondNumber -band $maskNumber))
}

# Chooses a valid IPv4 neighbor from the ARP cache without generating traffic or scanning.
function Get-WdAutomaticLanTarget {
    param($Snapshot)
    $arp = Get-WdSystemTool "arp.exe"
    if (-not $arp) {
        return @{ Target = $null; Detail = "arp.exe is not available, so a known local neighbor could not be detected automatically." }
    }
    $proc = Invoke-WdProcess -FilePath $arp -Arguments "-a" -TimeoutSeconds 20
    if ($proc.Error -or $proc.TimedOut) {
        return @{ Target = $null; Detail = "The neighbor cache could not be read automatically." }
    }
    $knownLocal = @{}
    $knownGateways = @{}
    foreach ($adapter in @($Snapshot.Adapters)) {
        foreach ($address in @($adapter.Addresses)) {
            if (Test-WdIPv4 $address) { $knownLocal[$address] = $true }
        }
        foreach ($gateway in @($adapter.Gateways)) {
            if (Test-WdIPv4 $gateway) { $knownGateways[$gateway] = $true }
        }
    }
    $seen = @{}
    $matches = [regex]::Matches(($proc.StdOut + "`n" + $proc.StdErr), '\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)){3}\b')
    foreach ($match in $matches) {
        $candidate = [string]$match.Value
        if ($seen.ContainsKey($candidate)) { continue }
        $seen[$candidate] = $true
        if ($knownLocal.ContainsKey($candidate) -or $knownGateways.ContainsKey($candidate)) { continue }
        foreach ($adapter in @($Snapshot.Adapters)) {
            if ($adapter.Link -ne "Connected") { continue }
            foreach ($localAddress in @($adapter.Addresses)) {
                if (-not (Test-WdIPv4 $localAddress)) { continue }
                foreach ($mask in @($adapter.Subnets)) {
                    if (Test-WdSameIPv4Subnet -First $candidate -Second $localAddress -Mask $mask) {
                        return @{ Target = $candidate; Detail = "A known neighbor on adapter $($adapter.Name) was selected from the existing ARP cache. No network scan was performed." }
                    }
                }
            }
        }
    }
    return @{ Target = $null; Detail = "No known LAN neighbor was found in the existing ARP cache. Automatic detection does not scan the network." }
}

# Pings a destination and records loss and latency as a network result.
function Add-WdPingResult {
    param(
        [string]$Module,
        [string]$CheckId,
        [string]$Target,
        [int]$Count,
        [string]$Purpose
    )
    $ping = Invoke-WdPing -Target $Target -Count $Count
    $evidence = "Target: $Target`nPurpose: $Purpose`n$($ping.Text)"
    if ($ping.Error) {
        New-WdResult -Module $Module -CheckId $CheckId -Status "COLLECTION_ERROR" -Source "ping.exe" -Evidence ($ping.Error + "`n" + $evidence) -Interpretation "Não foi possível coletar a sondagem ICMP." -Recommendation "Repita a sondagem. Nenhuma configuração de rede foi alterada."
        return
    }
    if ($ping.TimedOut -or $null -eq $ping.Loss) {
        New-WdResult -Module $Module -CheckId $CheckId -Status "INCONCLUSIVE" -Source "ping.exe" -Evidence $evidence -Interpretation "O ICMP não produziu uma medida utilizável de perda. Ausência de resposta pode indicar filtragem, não destino inacessível." -Recommendation "Compare com TCP quando disponível. O WDS não habilitou nem desabilitou ICMP."
        return
    }
    $loss = [int]$ping.Loss
    $averageText = "n/a"
    if ($null -ne $ping.Average) { $averageText = "$($ping.Average) ms" }
    $evidence = $evidence + "`nLoss: $loss%`nAverage: $averageText"
    if ($loss -eq 0 -and ($null -eq $ping.Average -or [int]$ping.Average -le 200)) {
        New-WdResult -Module $Module -CheckId $CheckId -Status "PASS" -Source "ping.exe" -Evidence $evidence -Interpretation "O destino respondeu ao ICMP sem perda medida. Isso confirma as respostas desta sondagem, não todas as rotas da rede." -Recommendation "Esta sondagem não indica alteração de rota ou firewall."
        return
    }
    if ($loss -ge 100) {
        New-WdResult -Module $Module -CheckId $CheckId -Status "INCONCLUSIVE" -Source "ping.exe" -Evidence $evidence -Interpretation "Não houve resposta ICMP. O ICMP pode ser bloqueado; isso não comprova indisponibilidade do destino." -Recommendation "Consulte o resultado TCP ou um teste local conhecido antes de considerar o destino indisponível."
        return
    }
    New-WdResult -Module $Module -CheckId $CheckId -Status "WARN" -Source "ping.exe" -Evidence $evidence -Interpretation "O ICMP apresentou perda ou latência elevada. A medição é válida para a sondagem, mas não identifica a causa." -Recommendation "Repita a sondagem e compare gateway, rede local e acesso externo. Nenhuma configuração foi alterada."
}

# Runs one independent network-diagnostic section to permit granular repetition.
function Invoke-WdNetworkSection {
    param([string]$Section)
    $module = "Network Diagnostics"
    $snapshot = Get-WdNetworkSnapshot
    switch ($Section) {
        "Adapter" {
            if ($snapshot.Error -and @($snapshot.Adapters).Count -eq 0) {
                New-WdResult -Module $module -CheckId "NET_ADAPTER" -Status "COLLECTION_ERROR" -Source $snapshot.Source -Evidence $snapshot.Error -Interpretation "Não foi possível enumerar os adaptadores de rede." -Recommendation "Repita a verificação. Nenhum adaptador foi habilitado ou desabilitado."
                return
            }
            $lines = New-Object System.Collections.ArrayList
            $connected = 0
            foreach ($adapter in @($snapshot.Adapters)) {
                if ($adapter.Link -eq "Connected") { $connected++ }
                [void]$lines.Add((Format-WdAdapterEvidence $adapter))
                [void]$lines.Add("---")
            }
            if (@($snapshot.Adapters).Count -eq 0) {
                New-WdResult -Module $module -CheckId "NET_ADAPTER" -Status "WARN" -Source $snapshot.Source -Evidence "No connected or IP-enabled adapter was returned." -Interpretation "O Windows não apresentou adaptador ativo. O rádio, cabo ou perfil pode estar desativado." -Recommendation "Selecione o adaptador esperado no Windows se precisar de conectividade. Nenhum estado foi alterado."
            }
            elseif ($connected -eq 0) {
                New-WdResult -Module $module -CheckId "NET_ADAPTER" -Status "WARN" -Source $snapshot.Source -Evidence ($lines -join "`n") -Interpretation "Foram encontrados adaptadores, mas nenhum reportou conexão ativa. Isso identifica a etapa de enlace, não a causa." -Recommendation "Confira o cabo, rádio sem fio ou perfil esperado. Nenhuma configuração foi alterada."
            }
            else {
                New-WdResult -Module $module -CheckId "NET_ADAPTER" -Status "PASS" -Source $snapshot.Source -Evidence ($lines -join "`n") -Interpretation "$connected adaptador(es) reportaram conexão ativa. O enlace não comprova alcance do DNS, gateway ou Internet." -Recommendation "Continue com as verificações de IP, gateway e resolução de nomes."
            }
        }
        "IP" {
            $lines = New-Object System.Collections.ArrayList
            $routableGateway = 0
            $apipaOnly = 0
            $routable = 0
            foreach ($adapter in @($snapshot.Adapters)) {
                [void]$lines.Add((Format-WdAdapterEvidence $adapter))
                if ($adapter.Routable) {
                    $routable++
                    $hasGateway = $false
                    foreach ($gateway in @($adapter.Gateways)) {
                        if (Test-WdIPv4 $gateway) { $hasGateway = $true }
                    }
                    if ($hasGateway) { $routableGateway++ }
                }
                if ($adapter.IpEnabled -and $adapter.Apipa -and -not $adapter.Routable) { $apipaOnly++ }
            }
            $evidence = $lines -join "`n"
            if ([string]::IsNullOrEmpty($evidence)) {
                $evidence = "No IP-enabled adapter data was returned."
                if ($snapshot.Error) { $evidence = $evidence + "`nCollector detail: $($snapshot.Error)" }
            }
            if ($routableGateway -gt 0 -and $apipaOnly -eq 0) {
                New-WdResult -Module $module -CheckId "NET_IP_CONFIGURATION" -Status "PASS" -Source $snapshot.Source -Evidence $evidence -Interpretation "Pelo menos um adaptador tem endereço diferente de APIPA e gateway IPv4. Isso não garante resposta do gateway." -Recommendation "Use os testes de gateway e DNS para as próximas etapas."
            }
            elseif ($routableGateway -gt 0 -and $apipaOnly -gt 0) {
                New-WdResult -Module $module -CheckId "NET_IP_CONFIGURATION" -Status "WARN" -Source $snapshot.Source -Evidence $evidence -Interpretation "Um adaptador está utilizável e outro tem somente endereço APIPA (169.254.0.0/16). APIPA indica falha de configuração IPv4 nesse adaptador, sem identificar a causa." -Recommendation "Investigue o adaptador APIPA separadamente daquele com gateway. Nenhuma configuração IP foi alterada."
            }
            elseif ($apipaOnly -gt 0 -and $routable -eq 0) {
                New-WdResult -Module $module -CheckId "NET_IP_CONFIGURATION" -Status "WARN" -Source $snapshot.Source -Evidence $evidence -Interpretation "A única configuração IPv4 encontrada é APIPA (169.254.0.0/16). Isso indica endereçamento automático de contingência, não a causa raiz." -Recommendation "Verifique DHCP, enlace e gateway. O WDS não renovou concessões nem alterou TCP/IP."
            }
            elseif ($routable -gt 0) {
                New-WdResult -Module $module -CheckId "NET_IP_CONFIGURATION" -Status "WARN" -Source $snapshot.Source -Evidence $evidence -Interpretation "Existe endereço configurado sem gateway IPv4 padrão. A comunicação local ainda pode funcionar." -Recommendation "Confirme se a rede deve ter gateway. Nenhum endereço foi alterado."
            }
            else {
                New-WdResult -Module $module -CheckId "NET_IP_CONFIGURATION" -Status "WARN" -Source $snapshot.Source -Evidence $evidence -Interpretation "Nenhum endereço de host utilizável foi encontrado nos adaptadores enumerados." -Recommendation "Conecte a rede esperada e repita o teste. Nenhuma configuração IP foi gravada."
            }
        }
        "ARP" {
            $gateway = Get-WdPrimaryGateway $snapshot
            if (-not $gateway) {
                New-WdResult -Module $module -CheckId "NET_ARP" -Status "SKIPPED" -Source "arp.exe" -Evidence "No IPv4 gateway was detected." -Interpretation "A resolução de vizinhança não foi testada porque não havia endereço de gateway." -Recommendation "Resolva primeiro a configuração IP. O cache ARP não foi limpo."
                return
            }
            $arp = Get-WdSystemTool "arp.exe"
            if (-not $arp) {
                New-WdResult -Module $module -CheckId "NET_ARP" -Status "COLLECTION_ERROR" -Source "arp.exe" -Evidence "arp.exe was not found." -Interpretation "Não foi possível ler o cache de vizinhança." -Recommendation "Tente em um sistema que disponha de arp.exe. O cache não foi alterado."
                return
            }
            $proc = Invoke-WdProcess -FilePath $arp -Arguments "-a" -TimeoutSeconds 20
            $text = Limit-WdText (($proc.StdOut + "`n" + $proc.StdErr)) 1200
            $evidence = "Gateway: $gateway`n$text"
            if ($proc.Error) {
                New-WdResult -Module $module -CheckId "NET_ARP" -Status "COLLECTION_ERROR" -Source "arp.exe" -Evidence ($proc.Error + "`n" + $evidence) -Interpretation "Não foi possível ler o cache de vizinhança." -Recommendation "Repita a verificação. O cache ARP não foi limpo."
            }
            elseif ($text -match [regex]::Escape($gateway)) {
                New-WdResult -Module $module -CheckId "NET_ARP" -Status "PASS" -Source "arp.exe" -Evidence $evidence -Interpretation "Existe uma entrada ARP para o gateway. Uma entrada em cache não garante alcance neste momento." -Recommendation "Use o teste de conectividade do gateway para uma verificação atual. O cache não foi alterado."
            }
            else {
                New-WdResult -Module $module -CheckId "NET_ARP" -Status "INCONCLUSIVE" -Source "arp.exe" -Evidence $evidence -Interpretation "Não havia entrada ARP para o gateway. Isso pode ocorrer antes de tráfego local e não comprova indisponibilidade." -Recommendation "Execute uma sondagem ao gateway e consulte novamente o cache. Nenhuma entrada foi excluída."
            }
        }
        "Gateway" {
            $gateway = Get-WdPrimaryGateway $snapshot
            if (-not $gateway) {
                New-WdResult -Module $module -CheckId "NET_GATEWAY" -Status "SKIPPED" -Source "ping.exe" -Evidence "No IPv4 gateway was detected." -Interpretation "A conectividade com o gateway não foi testada." -Recommendation "Confirme ou corrija primeiro o endereçamento. Nenhuma rota foi adicionada."
                return
            }
            Add-WdPingResult -Module $module -CheckId "NET_GATEWAY" -Target $gateway -Count 4 -Purpose "IPv4 default gateway"
        }
        "LAN" {
            $selection = Read-WdLanTarget -Snapshot $snapshot
            if (-not $selection -or -not $selection.Target) {
                New-WdResult -Module $module -CheckId "NET_LAN" -Status "SKIPPED" -Source "operator" -Evidence "No local test destination was provided." -Interpretation "O teste de rede local não foi executado. O WDS não varre a sub-rede em busca de hosts." -Recommendation "Use a detecção automática quando houver vizinho conhecido no cache ARP ou informe manualmente um IPv4 conhecido."
                return
            }
            $purpose = "Operator-supplied LAN host"
            if ($selection.Mode -eq "Automatic") { $purpose = "Known LAN neighbor selected automatically from the ARP cache" }
            Add-WdPingResult -Module $module -CheckId "NET_LAN" -Target $selection.Target -Count 4 -Purpose $purpose
        }
        "External" {
            $lines = New-Object System.Collections.ArrayList
            $reached = $false
            foreach ($target in @("1.1.1.1", "8.8.8.8")) {
                $open = Test-WdTcpPort -Target $target -Port 443 -TimeoutMs 5000
                [void]$lines.Add("TCP $target`:443 -> $open")
                if ($open) { $reached = $true }
            }
            $ping = Invoke-WdPing -Target "1.1.1.1" -Count 2
            [void]$lines.Add("ICMP 1.1.1.1 loss: $($ping.Loss)")
            $evidence = $lines -join "`n"
            if ($reached) {
                New-WdResult -Module $module -CheckId "NET_EXTERNAL_IP" -Status "PASS" -Source "TcpClient" -Evidence $evidence -Interpretation "Uma conexão TCP com IP público foi bem-sucedida sem DNS. Isso não comprova resolução de nomes nem acesso a todas as redes remotas." -Recommendation "Continue com a verificação DNS. Nenhuma regra de firewall foi alterada."
            }
            else {
                New-WdResult -Module $module -CheckId "NET_EXTERNAL_IP" -Status "INCONCLUSIVE" -Source "TcpClient" -Evidence $evidence -Interpretation "Os destinos IP públicos não aceitaram a sondagem TCP. A causa pode ser conectividade local, filtragem ou o destino remoto; não é falha local confirmada." -Recommendation "Compare os resultados de adaptador, IP e gateway. Nenhum destino externo foi considerado causa única."
            }
        }
        "DNS" {
            $servers = New-Object System.Collections.ArrayList
            foreach ($adapter in @($snapshot.Adapters)) {
                foreach ($server in @($adapter.DnsServers)) {
                    if ($server -and -not ($servers -contains $server)) { [void]$servers.Add($server) }
                }
            }
            $serverText = 'Não identificados na coleta de adaptadores'
            if ($servers.Count -gt 0) { $serverText = $servers -join ', ' }

            # Consult every domain, including when an earlier lookup succeeds.
            $domains = @('example.com', 'google.com', 'microsoft.com', 'github.com', 'cloudflare.com', 'one.one.one.one')
            $resolvedCount = 0
            $failedCount = 0
            $domainLines = New-Object System.Collections.ArrayList
            foreach ($name in $domains) {
                $addresses = @(Resolve-WdHostAddresses -Name $name | Where-Object { $_ })
                if ($addresses.Count -gt 0) {
                    $resolvedCount++
                    [void]$domainLines.Add("  [OK] $name - Resolvido")
                    $addressText = @($addresses | ForEach-Object { [string]$_ } | Select-Object -Unique) -join ', '
                    [void]$domainLines.Add("       Endereços retornados: $addressText")
                }
                else {
                    $failedCount++
                    [void]$domainLines.Add("  [!] $name - Não resolvido")
                    [void]$domainLines.Add('      Nenhum endereço retornado pelo resolvedor.')
                }
            }
            $ipReachable = Test-WdTcpPort -Target '1.1.1.1' -Port 443 -TimeoutMs 5000
            $status = Get-WdDnsAssessment -Resolved ($resolvedCount -gt 0) -IpReachable $ipReachable -FailedCount $failedCount
            $tcpText = 'Não'; if ($ipReachable) { $tcpText = 'Sim' }
            $evidenceLines = @(
                "Servidores DNS configurados: $serverText",
                "Domínios consultados: $($domains.Count)",
                "Domínios resolvidos: $resolvedCount/$($domains.Count)",
                "Domínios não resolvidos: $failedCount/$($domains.Count)",
                '',
                'Resultado por domínio:'
            )
            $evidenceLines += @($domainLines.ToArray())
            $evidenceLines += @('', "TCP 1.1.1.1:443: $tcpText", 'Método: resolvedor do sistema (pode utilizar cache, arquivo hosts ou políticas locais).')
            $evidence = $evidenceLines -join "`n"
            if ($status -eq 'PASS') {
                $interpretation = "Todos os $($domains.Count) domínios consultados foram resolvidos. Isso não comprova a disponibilidade de todos os domínios nem a resposta direta de cada servidor DNS configurado."
                $recommendation = 'Nenhuma intervenção DNS indicada pelos nomes testados. Nenhuma configuração foi alterada.'
            }
            elseif ($status -eq 'WARN') {
                $interpretation = "$resolvedCount de $($domains.Count) domínios foram resolvidos; $failedCount não retornaram endereços. A resolução é parcial e a causa pode estar no domínio, em políticas de filtragem ou no caminho de resolução."
                $recommendation = 'Repita a consulta dos domínios não resolvidos e verifique as políticas DNS e de acesso da rede. Nenhuma configuração foi alterada.'
            }
            elseif ($status -eq 'FAIL') {
                $interpretation = "Nenhum dos $($domains.Count) domínios foi resolvido, embora a sondagem TCP direta por IP tenha funcionado. Há falha de resolução nos nomes testados, mas a causa não foi isolada."
                $recommendation = 'Investigue os servidores DNS configurados, as políticas de resolução e possíveis bloqueios. Nenhuma configuração foi alterada.'
            }
            else {
                $interpretation = "Nenhum dos $($domains.Count) domínios foi resolvido e a sondagem TCP direta por IP não funcionou. Não foi possível isolar a resolução DNS de outras limitações de conectividade."
                $recommendation = 'Compare os resultados de adaptador, IP, gateway e conectividade externa antes de atribuir a causa ao DNS. Nenhuma configuração foi alterada.'
            }
            New-WdResult -Module $module -CheckId 'NET_DNS' -Status $status -Source 'System.Net.Dns' -Evidence $evidence -Interpretation $interpretation -Recommendation $recommendation
        }
        "HTTPS" {
            $addresses = @(Resolve-WdHostAddresses -Name "example.com")
            if ($addresses.Count -eq 0) {
                New-WdResult -Module $module -CheckId "NET_HTTPS" -Status "SKIPPED" -Source "HttpWebRequest" -Evidence "example.com did not resolve." -Interpretation "A solicitação HTTPS não foi enviada porque a resolução de nomes, uma etapa necessária, estava indisponível." -Recommendation "Consulte o resultado DNS antes de avaliar HTTP. Nenhum proxy ou repositório de certificados foi alterado."
                return
            }
            $proxyNote = "system proxy left unchanged"
            try {
                $proxy = [System.Net.WebRequest]::GetSystemWebProxy()
                $destination = New-Object System.Uri "https://example.com"
                $proxyUri = $proxy.GetProxy($destination)
                if ($proxyUri -and $proxyUri.AbsoluteUri -ne $destination.AbsoluteUri) {
                    $proxyNote = "system proxy would be used: $($proxyUri.AbsoluteUri)"
                }
            }
            catch { }
            $request = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create("https://example.com")
            $request.Method = "GET"
            $request.Timeout = 15000
            $request.AllowAutoRedirect = $true
            $request.UserAgent = "WDS"
            try {
                $response = $request.GetResponse()
                $code = [int]$response.StatusCode
                $response.Close()
                $status = "INCONCLUSIVE"
                $interpretation = "O servidor retornou HTTP $code. O transporte funcionou, mas a resposta não foi classificada como sucesso normal."
                if ($code -ge 200 -and $code -lt 400) {
                    $status = "PASS"
                    $interpretation = "Uma solicitação HTTP sobre TLS a example.com foi concluída. Isso confirma essa solicitação, não todos os sites ou cadeias de certificados."
                }
                New-WdResult -Module $module -CheckId "NET_HTTPS" -Status $status -Source "HttpWebRequest" -Evidence "URL: https://example.com`nHTTP status: $code`n$proxyNote" -Interpretation $interpretation -Recommendation "Nenhuma configuração de proxy, certificado ou firewall foi alterada."
            }
            catch {
                $detail = $_.Exception.Message
                $status = "INCONCLUSIVE"
                $interpretation = "A solicitação HTTPS falhou. Proxy, firewall, certificado, servidor remoto ou política podem causar isso; não comprova indisponibilidade local."
                if ($detail -match '(?i)trust|certificate|SSL|TLS|secure channel') {
                    $status = "WARN"
                    $interpretation = "A sessão TLS não foi aceita. Isso aponta para validação de certificado, interceptação ou política de protocolo, em vez de simples ausência de rota IP."
                }
                New-WdResult -Module $module -CheckId "NET_HTTPS" -Status $status -Source "HttpWebRequest" -Evidence ("URL: https://example.com`n$proxyNote`n" + $detail) -Interpretation $interpretation -Recommendation "Compare com o teste direto por IP. Nenhum certificado foi instalado e nenhum proxy foi alterado."
            }
        }
        "Stability" {
            $target = Get-WdPrimaryGateway $snapshot
            $purpose = "gateway stability"
            if (-not $target) {
                $target = "1.1.1.1"
                $purpose = "external IP stability because no IPv4 gateway was detected"
            }
            Add-WdPingResult -Module $module -CheckId "NET_STABILITY" -Target $target -Count 10 -Purpose $purpose
        }
    }
}

<#
.SYNOPSIS
    Executa verificações de adaptador, IP, ARP, gateway, LAN, internet, DNS, HTTPS e estabilidade.

.DESCRIPTION
    Cada seção é independente para preservar resultados quando outra coleta falha. A descoberta
    de destino LAN consulta somente o cache ARP existente e não realiza varredura de rede.
#>
function Invoke-NetworkDiagnostics {
    param([string]$Section = "All")
    Add-WdModuleReadiness -Module "Network Diagnostics" -NativeTools @("ping.exe", "arp.exe") -AnyCmdlets @("Get-CimInstance", "Get-WmiObject")
    $names = @("Adapter", "IP", "ARP", "Gateway", "LAN", "External", "DNS", "HTTPS", "Stability")
    if ($Section -eq "All") {
        foreach ($name in $names) {
            try { Invoke-WdNetworkSection -Section $name }
            catch {
                New-WdResult -Module "Network Diagnostics" -CheckId ("NET_" + $name.ToUpper()) -Status "COLLECTION_ERROR" -Source "exception" -Evidence $_.Exception.Message -Interpretation "Esta etapa de rede falhou na coleta. As etapas independentes ainda foram tentadas." -Recommendation "Analise o erro e repita a etapa. Nenhuma configuração de rede foi alterada."
            }
        }
    }
    else {
        Invoke-WdNetworkSection -Section $Section
    }
}

# Presents the required notice, obtains explicit acknowledgment, and opens mdsched.exe without controlling restart.
function Invoke-WdMemoryDiagnosticOffer {
    param([string]$Module)
    $scheduler = Get-WdSystemTool "mdsched.exe"
    if (-not $scheduler) {
        New-WdResult -Module $Module -CheckId "MEMORY_LIVE_TEST" -Status "SKIPPED" -Source "mdsched.exe" -Evidence "mdsched.exe was not found." -Interpretation "O Diagnóstico de Memória do Windows está indisponível; não é possível agendar o teste pelo WDS." -Recommendation "Utilize outro teste aprovado se necessário. O computador não foi reiniciado."
        return
    }

    Clear-WdScreen
    $notice = @(
        $script:WdRule,
        "DIAGNÓSTICO DE MEMÓRIA DO WINDOWS",
        $script:WdRule,
        "Esta opção abre a ferramenta nativa do Windows; ela não testa a RAM na sessão atual.",
        "Salve e feche seu trabalho antes de continuar.",
        "A caixa de diálogo do Windows permite escolher uma destas ações:",
        "  - Reiniciar agora e verificar problemas: o Windows reinicia imediatamente e executa o teste.",
        "  - Verificar problemas na próxima inicialização: o teste fica agendado para uma reinicialização futura.",
        "O WDS não reinicia o computador, não salva arquivos e não controla o resultado do teste.",
        "Ao continuar, você confirma que salvou seu trabalho e assume a decisão de reiniciar agora ou agendar o teste.",
        $script:WdRule
    )
    Write-Host ""
    Write-WdCenteredBlock -Lines $notice
    $acknowledgement = Read-WdOption "Digite CIENTE para abrir o Diagnóstico de Memória do Windows, ou Enter para cancelar"
    if ($acknowledgement.ToUpperInvariant() -ne "CIENTE") {
        New-WdResult -Module $Module -CheckId "MEMORY_LIVE_TEST" -Status "SKIPPED" -Source "operator" -Evidence "The operator did not provide the required CIENTE acknowledgement." -Interpretation "O Diagnóstico de Memória do Windows não foi aberto e nenhuma reinicialização foi solicitada." -Recommendation "Execute a opção novamente apenas depois de salvar seu trabalho e analisar as opções de reinicialização."
        return
    }
    $confirmation = Read-WdMenuOption "Abrir a ferramenta do Windows agora? [S/N]"
    if ($confirmation.ToUpperInvariant() -ne "S") {
        New-WdResult -Module $Module -CheckId "MEMORY_LIVE_TEST" -Status "SKIPPED" -Source "operator" -Evidence "The operator acknowledged the notice but declined to open Windows Memory Diagnostic." -Interpretation "Nenhum teste de memória foi agendado e nenhuma reinicialização foi solicitada." -Recommendation "Retorne quando puder aceitar uma reinicialização."
        return
    }
    try {
        Start-Process -FilePath $scheduler -ErrorAction Stop | Out-Null
        New-WdResult -Module $Module -CheckId "MEMORY_LIVE_TEST" -Status "INCONCLUSIVE" -Source "mdsched.exe" -Evidence "Windows Memory Diagnostic was opened from: $scheduler" -Interpretation "A próxima ação cabe à janela do Windows. O resultado só existe após a escolha de reinicialização, conclusão do teste e registro de evento." -Recommendation "Na janela do Windows, escolha reiniciar agora ou na próxima inicialização. Depois, execute o módulo de memória para consultar o resultado registrado."
    }
    catch {
        New-WdResult -Module $Module -CheckId "MEMORY_LIVE_TEST" -Status "COLLECTION_ERROR" -Source "mdsched.exe" -Evidence $_.Exception.Message -Interpretation "Não foi possível abrir o Diagnóstico de Memória do Windows. Nenhuma reinicialização foi solicitada." -Recommendation "Confirme se mdsched.exe está disponível e tente somente quando puder aceitar uma reinicialização."
    }
}

<#
.SYNOPSIS
    Coleta inventário de memória, eventos históricos e oferece o Diagnóstico de Memória do Windows.

.DESCRIPTION
    O teste ao vivo só é aberto após o aceite explícito do usuário. O WDS não reinicia o computador:
    a janela do mdsched.exe permite que o usuário escolha reiniciar agora ou no próximo reinício.
#>
function Invoke-MemoryInspector {
    param([bool]$OfferMemoryDiagnostic = $false)
    $module = "Memory Inspector"
    Add-WdModuleReadiness -Module $module -NativeTools @("mdsched.exe") -AnyCmdlets @("Get-CimInstance", "Get-WmiObject", "Get-WinEvent", "Get-EventLog")
    $computer = Get-WdWmi -ClassName "Win32_ComputerSystem"
    $modules = Get-WdWmi -ClassName "Win32_PhysicalMemory"
    if ($computer.Error -and $computer.Items.Count -eq 0) {
        New-WdResult -Module $module -CheckId "MEMORY_CAPACITY" -Status "COLLECTION_ERROR" -Source $computer.Source -Evidence $computer.Error -Interpretation "Não foi possível ler a capacidade de memória instalada." -Recommendation "Reexecute o módulo. Nenhuma configuração de memória foi alterada."
    }
    else {
        $total = $null
        if ($computer.Items.Count -gt 0) { $total = $computer.Items[0].TotalPhysicalMemory }
        New-WdResult -Module $module -CheckId "MEMORY_CAPACITY" -Status "PASS" -Source $computer.Source -Evidence ("Installed memory reported by Windows: " + (Format-WdBytes $total)) -Interpretation "Esta é a capacidade informada pelo Windows. Não demonstra que a RAM retém dados corretamente." -Recommendation "Utilize um teste dedicado antes de considerar a RAM fisicamente íntegra."
    }
    if ($modules.Error -and $modules.Items.Count -eq 0) {
        New-WdResult -Module $module -CheckId "MEMORY_MODULES" -Status "INCONCLUSIVE" -Source $modules.Source -Evidence $modules.Error -Interpretation "Os registros individuais de módulos de memória estavam indisponíveis." -Recommendation "A capacidade ainda pode ser conhecida pelo registro do sistema. Nenhum valor de firmware foi alterado."
    }
    elseif ($modules.Items.Count -eq 0) {
        New-WdResult -Module $module -CheckId "MEMORY_MODULES" -Status "INCONCLUSIVE" -Source $modules.Source -Evidence "Win32_PhysicalMemory returned no modules." -Interpretation "A disposição dos módulos é desconhecida. Isso é uma limitação da coleta, não uma falha detectada de RAM." -Recommendation "Verifique se o firmware disponibiliza dados SMBIOS de memória. Nenhum módulo foi recolocado."
    }
    else {
        $lines = New-Object System.Collections.ArrayList
        foreach ($stick in @($modules.Items)) {
            [void]$lines.Add("$($stick.DeviceLocator) | $($stick.BankLabel) | $(Format-WdBytes $stick.Capacity) | $($stick.Speed) MT/s | $($stick.Manufacturer)")
        }
        New-WdResult -Module $module -CheckId "MEMORY_MODULES" -Status "PASS" -Source $modules.Source -Evidence ($lines -join "`n") -Interpretation "O inventário dos módulos foi coletado. Inventário não exercita a memória." -Recommendation "Nenhuma temporização de memória ou configuração de firmware foi alterada."
    }

    Add-WdEventResult -Module $module -CheckId "MEMORY_WHEA" -ProviderName "Microsoft-Windows-WHEA-Logger" -Subject "hardware-error (WHEA) records"

    $window = Format-WdEventWindow
    $history = Get-WdEvents -LogName "System" -ProviderName "Microsoft-Windows-MemoryDiagnostics-Results" -StartTime $script:WdEventStart -EndTime $script:WdEventEnd -Id @(1201,1202) -MaxEvents 30
    if ($history.Error -and -not $history.Empty) {
        New-WdResult -Module $module -CheckId "MEMORY_PRIOR_TEST" -Status "COLLECTION_ERROR" -Source $history.Source -Evidence "Período: $window`n$($history.Error)" -Interpretation "Não foi possível ler resultados anteriores do Diagnóstico de Memória do Windows." -Recommendation "Consulte o log Sistema manualmente se necessário. Nenhum resultado foi excluído."
    }
    else {
        $selected = $null
        foreach ($record in @($history.Records)) {
            if ($null -eq $record) { continue }
            if ([int]$record.Id -ne 1201 -and [int]$record.Id -ne 1202) { continue }
            if ($null -eq $selected -or ($record.Time -and $selected.Time -and $record.Time -gt $selected.Time)) {
                $selected = $record
            }
        }
        if ($null -eq $selected) {
            New-WdResult -Module $module -CheckId "MEMORY_PRIOR_TEST" -Status "INCONCLUSIVE" -Source $history.Source -Evidence "Período: $window`nNenhum evento 1201 ou 1202 encontrado no período." -Interpretation "Não foi encontrado resultado do diagnóstico de memória na janela selecionada. Podem existir resultados fora dela. Isso não é aprovação." -Recommendation "Abra o módulo de memória quando puder aceitar uma reinicialização, leia o aviso e utilize a janela de diagnóstico do Windows."
        }
        elseif ([int]$selected.Id -eq 1202) {
            $stamp = ""
            if ($selected.Time) { $stamp = ([datetime]$selected.Time).ToString("yyyy-MM-dd HH:mm:ss") }
            New-WdResult -Module $module -CheckId "MEMORY_PRIOR_TEST" -Status "FAIL" -Source $history.Source -Evidence "Período: $window`nÚltimo resultado no período: evento 1202 em $stamp`n$($selected.Message)" -Interpretation "O resultado armazenado do diagnóstico de memória reportou erros de hardware. Não identifica módulo ou slot." -Recommendation "Repita o teste e isole os módulos manualmente. Nenhuma reinicialização ou recolocação de hardware foi feita."
        }
        else {
            $stamp = ""
            if ($selected.Time) { $stamp = ([datetime]$selected.Time).ToString("yyyy-MM-dd HH:mm:ss") }
            New-WdResult -Module $module -CheckId "MEMORY_PRIOR_TEST" -Status "PASS" -Source $history.Source -Evidence "Período: $window`nÚltimo resultado no período: evento 1201 em $stamp`n$($selected.Message)" -Interpretation "O teste armazenado não reportou erros. Isso não comprova integridade atual da RAM nem sob toda carga." -Recommendation "Trate o resultado como histórico. Execute novo teste se os sintomas forem posteriores ao evento."
        }
    }

    if ($OfferMemoryDiagnostic) {
        Invoke-WdMemoryDiagnosticOffer -Module $module
    }
    else {
        New-WdResult -Module $module -CheckId "MEMORY_LIVE_TEST" -Status "SKIPPED" -Source "operator" -Evidence "The live Windows Memory Diagnostic prompt was not offered in this run." -Interpretation "O teste de memória exige confirmação explícita porque a ferramenta do Windows pode reiniciar agora ou agendar a próxima reinicialização." -Recommendation "Execute o módulo de memória diretamente quando puder salvar o trabalho e decidir sobre a reinicialização."
    }
}

<#
.SYNOPSIS
    Registra a identificação do Windows, ambiente PowerShell, hardware, privilégios e recursos.

.DESCRIPTION
    Este módulo descreve o contexto da execução. Ele não considera pré-requisitos como resultados
    aprovados e não modifica políticas, firmware ou privilégios.
#>
function Invoke-SystemConfiguration {
    $module = "System Configuration"
    Add-WdModuleReadiness -Module $module -AnyCmdlets @("Get-CimInstance", "Get-WmiObject")
    if (-not $script:WdEnv -or -not $script:WdEnv.CaptionRaw) { Initialize-WdEnvironment }
    $boot = ""
    $os = Get-WdWmi -ClassName "Win32_OperatingSystem"
    if ($os.Items.Count -gt 0) {
        $started = ConvertTo-WdDate $os.Items[0].LastBootUpTime
        if ($started) { $boot = $started.ToString("yyyy-MM-dd HH:mm:ss") }
    }
    $identity = "Caption: $($script:WdEnv.CaptionRaw)`nVersion: $($script:WdEnv.Version)`nBuild: $($script:WdEnv.Build)`nArchitecture: $($script:WdEnv.Architecture)`nComputer: $($script:WdEnv.Computer)`nLast boot: $boot"
    if ($script:WdEnv.CaptionRaw) {
        New-WdResult -Module $module -CheckId "SYS_OS_IDENTITY" -Status "PASS" -Source $os.Source -Evidence $identity -Interpretation "A identidade do sistema operacional foi coletada como contexto, não como diagnóstico de saúde." -Recommendation "Utilize essa identificação ao comparar o relatório com outra máquina."
    }
    else {
        New-WdResult -Module $module -CheckId "SYS_OS_IDENTITY" -Status "COLLECTION_ERROR" -Source $os.Source -Evidence ([string]$os.Error) -Interpretation "Não foi possível coletar a identidade do sistema operacional." -Recommendation "Decisões posteriores de compatibilidade podem ficar limitadas. Nenhuma configuração foi alterada."
    }

    $edition = "Desktop"
    if ($PSVersionTable.PSObject.Properties["PSEdition"]) { $edition = [string]$PSVersionTable.PSEdition }
    $psEvidence = "Version: $($script:WdEnv.PowerShell)`nEdition: $edition`nCLR: $($PSVersionTable.CLRVersion)`nPath: $($PSVersionTable.PSVersion)"
    New-WdResult -Module $module -CheckId "SYS_POWERSHELL" -Status "PASS" -Source "PSVersionTable" -Evidence "PowerShell: $($PSVersionTable.PSVersion)`nEdition: $edition`nCLR: $($PSVersionTable.CLRVersion)" -Interpretation "O ambiente do script foi identificado. A detecção de recursos ainda ocorre antes de cada comando opcional." -Recommendation "Nenhuma política de execução ou instalação do PowerShell foi alterada."

    $computer = Get-WdWmi -ClassName "Win32_ComputerSystem"
    $cpu = Get-WdWmi -ClassName "Win32_Processor"
    $bios = Get-WdWmi -ClassName "Win32_BIOS"
    $lines = New-Object System.Collections.ArrayList
    if ($computer.Items.Count -gt 0) {
        $item = $computer.Items[0]
        [void]$lines.Add("Manufacturer: $($item.Manufacturer)")
        [void]$lines.Add("Model: $($item.Model)")
        [void]$lines.Add("Memory: $(Format-WdBytes $item.TotalPhysicalMemory)")
    }
    if ($cpu.Items.Count -gt 0) {
        $item = $cpu.Items[0]
        [void]$lines.Add("Processor: $($item.Name)")
        [void]$lines.Add("Cores: $($item.NumberOfCores); logical: $($item.NumberOfLogicalProcessors)")
    }
    if ($bios.Items.Count -gt 0) {
        [void]$lines.Add("BIOS: $($bios.Items[0].Manufacturer) $($bios.Items[0].SMBIOSBIOSVersion)")
    }
    if ($lines.Count -eq 0) {
        New-WdResult -Module $module -CheckId "SYS_HARDWARE" -Status "COLLECTION_ERROR" -Source "CIM/WMI" -Evidence "Computer, processor, and BIOS queries returned no records." -Interpretation "O contexto de hardware está ausente nesta execução." -Recommendation "Reexecute o módulo. Nenhuma configuração de firmware foi alterada."
    }
    else {
        New-WdResult -Module $module -CheckId "SYS_HARDWARE" -Status "PASS" -Source "CIM/WMI" -Evidence ($lines -join "`n") -Interpretation "A identidade do hardware foi coletada como contexto, não como teste de estresse ou saúde." -Recommendation "Nenhuma configuração de firmware, CPU ou memória foi alterada."
    }

    if ($script:WdEnv.IsAdmin) {
        New-WdResult -Module $module -CheckId "SYS_PRIVILEGES" -Status "PASS" -Source "WindowsIdentity" -Evidence "Execution: Administrator" -Interpretation "A sessão possui privilégios administrativos. As verificações que os exigem podem ser tentadas." -Recommendation "A elevação foi detectada, não solicitada ou modificada."
    }
    else {
        New-WdResult -Module $module -CheckId "SYS_PRIVILEGES" -Status "WARN" -Source "WindowsIdentity" -Evidence "Execution: Standard user" -Interpretation "A sessão não possui privilégios administrativos. Verificações protegidas serão ignoradas; as independentes poderão ser executadas." -Recommendation "Execute o WDS como administrador para integridade do sistema e logs com acesso negado. O WDS não eleva privilégios automaticamente."
    }

    $tools = @(
        "sfc.exe",
        "Dism.exe",
        "ping.exe",
        "arp.exe"
    )
    $capability = New-Object System.Collections.ArrayList
    foreach ($tool in $tools) {
        $path = Get-WdSystemTool $tool
        if ($path) { [void]$capability.Add("${tool}: disponível") }
        else { [void]$capability.Add("${tool}: não encontrado") }
    }
    foreach ($command in @("Get-CimInstance", "Get-WmiObject", "Get-WinEvent", "Get-EventLog", "ConvertTo-Json")) {
        if (Get-Command $command -ErrorAction SilentlyContinue) { [void]$capability.Add("${command}: disponível") }
        else { [void]$capability.Add("${command}: not available") }
    }
    [void]$capability.Add("DISM image health supported by detected Windows version: $(Test-WdDismSupported)")
    New-WdResult -Module $module -CheckId "SYS_CAPABILITIES" -Status "PASS" -Source "compatibility" -Evidence ($capability -join "`n") -Interpretation "Este é o mapa de recursos de coleta do ambiente. Um comando ausente é limitação da plataforma, não falha detectada do Windows." -Recommendation "Compare as verificações não executadas e os erros de coleta com este mapa. Nada foi instalado."
}

# Reads a text response and trims whitespace, preserving empty input as cancellation.
function Read-WdOption {
    param([string]$Prompt)
    $value = Read-Host $Prompt
    if ($null -eq $value) { return '' }
    return $value.Trim()
}

# Centralizes menu input for console hosts and delegates normalization to Read-WdOption.
function Read-WdMenuOption {
    param([string]$Prompt)
    # Menus have the same input behavior in ConsoleHost and other PS hosts.
    return (Read-WdOption $Prompt)
}

# Lets the user choose ARP detection, manually enter IPv4, or skip the LAN check.
function Read-WdLanTarget {
    param($Snapshot)
    Clear-WdScreen
    Write-Host ""
    Write-WdCenteredBlock -Lines @(
        "Windows Diagnostic Survey (WDS) | Local network connectivity",
        "Choose how to select a local IPv4 destination:",
        "[1] Automatically detect a known neighbor",
        "[2] Enter an IP address manually",
        "[0] Do not run this check",
        "Automatic detection consults the existing ARP cache; it does not scan the network."
    )
    while ($true) {
        $choice = Read-WdMenuOption "Select"
        if ($choice -eq "0") { return $null }
        if ($choice -eq "1") {
            $automatic = Get-WdAutomaticLanTarget -Snapshot $Snapshot
            if ($automatic.Target) {
                Write-WdCenteredBlock -Lines @(
                    "Automatically selected destination: $($automatic.Target)",
                    "The address came from the existing ARP cache; no scan was performed."
                )
                return @{ Target = [string]$automatic.Target; Mode = "Automatic" }
            }
            Write-WdCenteredBlock -Lines @(
                "Automatic selection was unavailable.",
                $automatic.Detail,
                "[1] Try automatic detection again",
                "[2] Enter an IP address manually",
                "[0] Do not run this check"
            )
            continue
        }
        if ($choice -eq "2") {
            while ($true) {
                $ip = Read-WdOption "IP address"
                if (Test-WdIPv4 $ip) {
                    Write-WdCenteredBlock -Lines @("The address only selects the destination; it does not mean the check passed.")
                    return @{ Target = $ip; Mode = "Manual" }
                }
                Write-WdCenteredBlock -Lines @("Invalid IPv4 address.", "[1] Try again", "[0] Do not run this check")
                $again = Read-WdMenuOption "Select"
                if ($again -eq "0") { return $null }
            }
        }
        Write-WdCenteredBlock -Lines @("Invalid option. Enter 1, 2, or 0.")
    }
}

# Shows the menu header with current system, architecture, PowerShell, and privilege context.
function Show-WdHeader {
    param([string]$Title = 'Main menu')
    Write-WdTitle $Title
    Write-WdLine 'Windows Diagnostic Survey (WDS) | Diagnostics only' 'Gray'
    Write-WdSection 'ENVIRONMENT INFORMATION'
    Write-WdLine "System         : $(Format-WdOsLabel)"
    Write-WdLine "Platform       : $($script:WdStartup.Platform) | Version: $($script:WdEnv.Version)"
    Write-WdLine "Build          : $($script:WdEnv.Build)"
    Write-WdLine "Architecture   : $($script:WdEnv.Architecture)"
    Write-WdLine "PowerShell     : $($script:WdStartup.PowerShellVersion) ($($script:WdStartup.ProcessArchitecture))"
    if ($script:WdEnv.IsAdmin) { Write-WdLine 'Execution      : Administrator' 'Green' }
    else { Write-WdLine 'Execution      : Standard user (protected checks may be limited)' 'Yellow' }
    $support = Get-WdWindowsSupport
    $color = 'Yellow'; if ($support.Supported) { $color = 'Green' }
    Write-WdLine "Compatibility  : $($support.Reason)" $color
    Write-WdLine ''
}

# Gets console width with a safe fallback for hosts without RawUI.
function Get-WdConsoleWidth {
    try {
        $width = [int]$Host.UI.RawUI.WindowSize.Width
        if ($width -gt 0) { return $width }
    }
    catch { }
    return 80
}

# Clears the screen when supported by the host without making execution depend on an interactive console.
function Clear-WdScreen {
    try {
        Clear-Host
    }
    catch { }
}

# Retains one entry point for informational blocks; the current presentation uses left alignment for readability.
function Write-WdCenteredBlock {
    param([string[]]$Lines)
    # Retain the original helper name for callers, but align all output to the left.
    foreach ($line in @($Lines)) { Write-WdLine $line }
}

# Orchestrates one isolated module run, times it, and sends its report to navigation.
function Start-WdSingle {
    param([scriptblock]$Action, [string]$ModuleName = 'WDS', [string]$Scope = 'Complete module', [string]$Section = '')
    do {
        $eventPeriod = '7 days'
        if (Test-WdModuleUsesEventPeriod $ModuleName) {
            $eventPeriod = Read-WdEventPeriod -ModuleName $ModuleName
            if (-not $eventPeriod) { return }
        }
        Clear-WdScreen
        Reset-WdRun
        Set-WdEventPeriod -Period $eventPeriod -EndTime $script:WdStarted
        $script:WdScope = $Scope
        Write-WdTitle (Get-WdModuleDisplayName $ModuleName)
        Write-WdLine "Scope: $Scope | ID: $($script:WdExecutionId)" 'Gray'
        if (Test-WdModuleUsesEventPeriod $ModuleName) { Write-WdLine "Historical-query period: $(Format-WdEventWindow)" 'Gray' }
        Write-WdSection 'RUNNING CHECKS'
        Write-WdLine 'Starting collection; no automatic correction will be applied.' 'Blue'
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $script:WdShowProgress = $true
        try { if ($Section) { & $Action $Section | Out-Null } else { & $Action | Out-Null } }
        catch {
            New-WdResult -Module $ModuleName -CheckId 'MODULE_EXECUTION' -Status 'COLLECTION_ERROR' -Source 'exception' -Evidence $_.Exception.Message -Interpretation 'The module was interrupted by an unexpected error. Earlier results were retained.' -Recommendation 'Rerun the module after reviewing the error.' | Out-Null
        }
        finally { $timer.Stop(); $script:WdModuleTimings[$ModuleName] = $timer.ElapsedMilliseconds; $script:WdShowProgress = $false }
        if (@(Get-WdDiagnosticItems $script:WdResults).Count -eq 0) {
            New-WdResult -Module $ModuleName -CheckId 'MODULE_EMPTY' -Status 'INCONCLUSIVE' -Source 'orchestrator' -Evidence 'The module returned no checks.' -Interpretation 'There is insufficient evidence for classification.' -Recommendation 'Rerun the module.' | Out-Null
        }
        $report = Publish-WdReport
        $nav = Show-WdReportNavigation -Report $report -LogPath $script:WdLastLogPath
    } while ($nav -eq 'RERUN')
}

# Orchestrates all eight modules in order and preserves results if an independent module fails.
function Start-WdAll {
    do {
        $eventPeriod = Read-WdEventPeriod -Full
        if (-not $eventPeriod) { return }
        Clear-WdScreen
        Reset-WdRun
        Set-WdEventPeriod -Period $eventPeriod -EndTime $script:WdStarted
        $script:WdScope = 'Complete Windows diagnostic'
        Write-WdTitle 'Complete Windows diagnostic'
        Write-WdLine "Historical-query period: $(Format-WdEventWindow)" 'Gray'
        Write-WdLine 'System integrity may require a long run. No repair will be performed.' 'Gray'
        $steps = @(
            @{ Name = 'System Integrity'; Action = { Invoke-SystemIntegrity } },
            @{ Name = 'Registry Inspector'; Action = { Invoke-RegistryInspector } },
            @{ Name = 'Event Analyzer'; Action = { Invoke-EventAnalyzer } },
            @{ Name = 'Driver & Device Inspector'; Action = { Invoke-DriverInspector } },
            @{ Name = 'Storage Inspector'; Action = { Invoke-StorageInspector } },
            @{ Name = 'Network Diagnostics'; Action = { Invoke-NetworkDiagnostics -Section 'All' } },
            @{ Name = 'Memory Inspector'; Action = { Invoke-MemoryInspector -OfferMemoryDiagnostic $false } },
            @{ Name = 'System Configuration'; Action = { Invoke-SystemConfiguration } }
        )
        $index = 0
        $script:WdShowProgress = $true
        try {
            foreach ($step in $steps) {
                $index++
                Write-WdSection "[$index/$($steps.Count)] $(Get-WdModuleDisplayName $step.Name)" 'Cyan'
                Write-WdLine '[RUNNING]' 'Blue'
                $timer = [Diagnostics.Stopwatch]::StartNew()
                try { & $step.Action | Out-Null }
                catch {
                    New-WdResult -Module $step.Name -CheckId 'MODULE_EXECUTION' -Status 'COLLECTION_ERROR' -Source 'exception' -Evidence $_.Exception.Message -Interpretation 'The module was interrupted before completion. Independent modules will still be attempted.' -Recommendation 'Review the error and run the module separately.' | Out-Null
                }
                finally { $timer.Stop(); $script:WdModuleTimings[$step.Name] = $timer.ElapsedMilliseconds }
                $found = @(Get-WdDiagnosticItems $script:WdResults | Where-Object { $_.module -eq $step.Name })
                if (-not $found.Count) { New-WdResult -Module $step.Name -CheckId 'MODULE_EMPTY' -Status 'INCONCLUSIVE' -Source 'orchestrator' -Evidence 'No result was returned.' -Interpretation 'There is insufficient evidence for classification.' -Recommendation 'Run the module separately.' | Out-Null }
                Write-WdLine "Modules processed: $index/$($steps.Count) | Duration: $(Format-WdDuration $timer.Elapsed)" 'Gray'
            }
        }
        finally { $script:WdShowProgress = $false }
        $report = Publish-WdReport
        $nav = Show-WdReportNavigation -Report $report -LogPath $script:WdLastLogPath
    } while ($nav -eq 'RERUN')
}

# Shows the submenu that runs all network diagnostics or one individual section.
function Show-WdNetworkMenu {
    $options = @(
        @{Key='1'; Section='All'; Label='Run all network checks'},
        @{Key='2'; Section='Adapter'; Label='Network adapters'},
        @{Key='3'; Section='IP'; Label='IP configuration'},
        @{Key='4'; Section='ARP'; Label='Network neighbors (ARP)'},
        @{Key='5'; Section='Gateway'; Label='Gateway connectivity'},
        @{Key='6'; Section='LAN'; Label='Local network connectivity'},
        @{Key='7'; Section='External'; Label='External IP connectivity'},
        @{Key='8'; Section='DNS'; Label='Name resolution (DNS)'},
        @{Key='9'; Section='HTTPS'; Label='TCP / HTTPS connectivity'},
        @{Key='10'; Section='Stability'; Label='Connection stability'}
    )
    while ($true) {
        Clear-WdScreen
        Show-WdHeader 'Main menu / Network diagnostics'
        Write-WdLine 'Objective: check connectivity and network configuration.' 'Gray'
        Write-WdSection 'AVAILABLE CHECKS'
        foreach ($option in $options) { Write-WdLine "[$($option.Key)] $($option.Label)" }
        Write-WdLine '[0] Return to main menu'
        $choice = Read-WdMenuOption 'Select an option'
        if ($choice -eq '0') { return }
        $selected = @($options | Where-Object { $_.Key -eq $choice })
        if (-not $selected.Count) { Write-WdLine 'Invalid option.' 'Yellow'; Read-WdOption 'Press Enter' | Out-Null; continue }
        $section = [string]$selected[0].Section
        $action = { param($SelectedSection) Invoke-NetworkDiagnostics -Section $SelectedSection }
        $scope = 'Complete module'; if ($section -ne 'All') { $scope = 'Individual check: ' + $selected[0].Label }
        Start-WdSingle -Action $action -ModuleName 'Network Diagnostics' -Scope $scope -Section $section
    }
}

# Writes the main-menu options without requesting input.
function Show-WdMainMenu {
    Write-WdSection 'COMPLETE DIAGNOSTIC'
    Write-WdLine '[1] Run all diagnostics'
    Write-WdSection 'INDIVIDUAL DIAGNOSTICS'
    foreach ($line in @('[2] System integrity','[3] Windows Registry','[4] Event analysis','[5] Drivers and devices','[6] Storage','[7] Network diagnostics','[8] Memory','[9] System configuration')) { Write-WdLine $line }
    Write-WdSection 'TOOLS'
    Write-WdLine '[H] TXT report history'
    Write-WdLine '[S] About WDS'
    Write-WdLine '[C] Toggle colors for this session'
    Write-WdLine '[0] Exit'
    Write-WdLine ''
}

<#
.SYNOPSIS
    Starts the main WDS interactive interface.

.DESCRIPTION
    Runs initial validation, blocks incompatible platforms, and displays the diagnostic menu.
    This function is called automatically only when the file is directly executed.
#>
function Start-WDS {
    Clear-WdScreen
    $script:WdStartup = Test-WdStartupEnvironment
    if (@($script:WdStartup.Problems).Count -gt 0) { Show-WdStartupEnvironment -Startup $script:WdStartup; return }
    Initialize-WdEnvironment
    $windowsSupport = Get-WdWindowsSupport
    if (-not $windowsSupport.Supported) { Show-WdStartupEnvironment -Startup $script:WdStartup; Write-WdLine "[BLOCKED] $($windowsSupport.Reason)" 'Red'; return }
    while ($true) {
        Clear-WdScreen
        Show-WdHeader
        Show-WdMainMenu
        $choice = (Read-WdMenuOption 'Select an option').ToUpperInvariant()
        switch ($choice) {
            '1' { Start-WdAll }
            '2' { Start-WdSingle -ModuleName 'System Integrity' -Action { Invoke-SystemIntegrity } }
            '3' { Start-WdSingle -ModuleName 'Registry Inspector' -Action { Invoke-RegistryInspector } }
            '4' { Start-WdSingle -ModuleName 'Event Analyzer' -Action { Invoke-EventAnalyzer } }
            '5' { Start-WdSingle -ModuleName 'Driver & Device Inspector' -Action { Invoke-DriverInspector } }
            '6' { Start-WdSingle -ModuleName 'Storage Inspector' -Action { Invoke-StorageInspector } }
            '7' { Show-WdNetworkMenu }
            '8' { Start-WdSingle -ModuleName 'Memory Inspector' -Action { Invoke-MemoryInspector -OfferMemoryDiagnostic $true } }
            '9' { Start-WdSingle -ModuleName 'System Configuration' -Action { Invoke-SystemConfiguration } }
            'H' { Show-WdHistory }
            'S' { Clear-WdScreen; Write-WdTitle 'About'; Write-WdLine 'Windows Diagnostic Survey (WDS): a Windows diagnostic tool for the PowerShell CLI.'; Write-WdLine 'The tool collects evidence, classifies results, and allows on-demand report export. It does not apply automatic repairs.'; Write-WdLine 'Native memory diagnostics require confirmation and may offer a restart.'; Read-WdOption 'Press Enter to return' | Out-Null }
            'C' { $script:WdNoColor = -not $script:WdNoColor }
            '0' { Write-WdLine 'WDS closed.'; return }
            default { Write-WdLine 'Invalid option.' 'Yellow'; Read-WdOption 'Press Enter' | Out-Null }
        }
    }
}

# Maps each result status to a console color without changing its diagnostic meaning.
function Get-WdStatusColor {
    param([string]$Status)
    switch ($Status) {
        'PASS' { 'Green' }
        'WARN' { 'Yellow' }
        'FAIL' { 'Red' }
        'COLLECTION_ERROR' { 'Magenta' }
        'INCONCLUSIVE' { 'Cyan' }
        'RUNNING' { 'Blue' }
        default { 'Gray' }
    }
}

# Writes a console line with optional indentation and color while respecting the no-color session preference.
function Write-WdLine {
    param([string]$Text = '', [string]$Color = 'White', [int]$Indent = 0, [switch]$NoNewline)
    $prefix = ' ' * $Indent
    # Do not interpret control characters from native diagnostic output.
    $Text = $Text -replace '[\x00-\x08\x0B-\x0C\x0E-\x1F\x7F]', ''
    $width = [Math]::Max(12, (Get-WdConsoleWidth) - $Indent - 1)
    foreach ($part in ($Text -split '\r?\n')) {
        $remaining = $part
        while ($remaining.Length -gt $width) {
            $cut = $remaining.LastIndexOf(' ', $width - 1)
            if ($cut -lt 1) { $cut = $width }
            $line = $prefix + $remaining.Substring(0, $cut)
            if ($script:WdNoColor -or $env:NO_COLOR) { Write-Host $line } else { Write-Host $line -ForegroundColor $Color }
            $remaining = $remaining.Substring($cut).TrimStart()
        }
        if ($script:WdNoColor -or $env:NO_COLOR) { Write-Host ($prefix + $remaining) -NoNewline:$NoNewline }
        else { Write-Host ($prefix + $remaining) -ForegroundColor $Color -NoNewline:$NoNewline }
    }
}

# Writes a consistent section separator for menu and result screens.
function Write-WdSection {
    param([string]$Title, [string]$Color = 'Cyan')
    Write-WdLine ('-' * [Math]::Min(72, [Math]::Max(12, (Get-WdConsoleWidth) - 1))) 'DarkGray'
    Write-WdLine $Title $Color
}

# Writes a screen title using WDS standard visual separators.
function Write-WdTitle {
    param([string]$Title)
    Write-WdLine ('=' * [Math]::Min(72, [Math]::Max(12, (Get-WdConsoleWidth) - 1))) 'DarkGray'
    Write-WdLine "WDS | $Title" 'Cyan'
    Write-WdLine ('=' * [Math]::Min(72, [Math]::Max(12, (Get-WdConsoleWidth) - 1))) 'DarkGray'
}

# Removes prerequisites from the list used for diagnostic counts, classification, and presentation.
function Get-WdDiagnosticItems {
    param($Results)
    foreach ($item in @($Results)) { if ($item -and $item.check_id -ne 'MODULE_PREREQUISITES') { $item } }
}

# Sorts results by severity and name to prioritize relevant failures and limitations.
function Get-WdSortedItems {
    param($Results)
    foreach ($status in @('FAIL','WARN','COLLECTION_ERROR','INCONCLUSIVE','SKIPPED','NOT_APPLICABLE','PASS')) {
        foreach ($item in @($Results)) { if ($item -and $item.status -eq $status) { $item } }
    }
}

# Defines explanatory severity for each check without replacing the calculated status.
function Get-WdSeverity {
    param([string]$Status)
    # Priority for investigation, not a claim of hardware criticality.
    switch ($Status) {
        'FAIL' { 'High' }
        'WARN' { 'Moderate' }
        'PASS' { 'None identified' }
        default { 'Not assessed' }
    }
}

# Returns the technical objective for every check identifier shown in the report.
function Get-WdObjective {
    param([string]$CheckId)
    if ($CheckId -match '^DEVICE_DRIVER_STATUS') { return 'Query Plug and Play configuration error codes.' }
    $map = @{
        MODULE_PREREQUISITES = 'Check the availability of declared capabilities and privileges.'
        MODULE_EXECUTION = 'Record unexpected execution interruptions.'
        MODULE_EMPTY = 'Record the absence of module results.'
        SFC_VERIFYONLY = 'Check protected Windows files without repairing them.'
        DISM_CHECKHEALTH = 'Query Windows-image corruption indication.'
        DISM_SCANHEALTH = 'Examine the component store without repairing it.'
        REG_WINDOWS_VERSION = 'Check Windows identification and build in the Registry.'
        REG_REBOOT_PENDING = 'Search known pending-restart indicators.'
        REG_BOOT_EXECUTE = 'Check the autocheck startup entry.'
        REG_PAGEFILE = 'Identify page-file configuration.'
        REG_CRASH_CONTROL = 'Read memory-dump configuration.'
        REG_PROXY = 'Query the current-user proxy configuration.'
        REG_KEY_PERMISSIONS = 'Check whether the key ACL can be read.'
        EVENT_SERVICE_CONTROL = 'Query Service Control Manager events.'
        EVENT_DISK = 'Query disk events.'
        EVENT_WHEA = 'Query WHEA hardware records.'
        EVENT_KERNEL_POWER = 'Query Kernel-Power 41 events.'
        EVENT_APPLICATION = 'Query application-failure events.'
        DEVICE_ENUMERATION = 'Inventory Windows-recognized devices.'
        DEVICE_OTHER_CODES = 'Record other device error codes.'
        DRIVER_SIGNATURE = 'Inspect driver-signature records.'
        SETUPAPI_LOG = 'Search error markers in SetupAPI installation sections started during the selected period.'
        STORAGE_INVENTORY = 'Inventory disks and Windows-reported states.'
        STORAGE_CAPACITY = 'Measure free space on fixed volumes.'
        STORAGE_HEALTH = 'Query storage-provider reported health.'
        STORAGE_DISK_EVENTS = 'Query storage-related events.'
        NET_ADAPTER = 'Identify adapters and connection states.'
        NET_IP_CONFIGURATION = 'Check IPv4 addresses, APIPA, and gateway.'
        NET_ARP = 'Query gateway presence in the ARP cache.'
        NET_GATEWAY = 'Test ICMP responses from the gateway.'
        NET_LAN = 'Test ICMP responses from a selected local destination.'
        NET_EXTERNAL_IP = 'Test TCP connectivity to public addresses without DNS.'
        NET_DNS = 'Test resolution of multiple public domains by the system resolver.'
        NET_HTTPS = 'Test an HTTPS request to a reference domain.'
        NET_STABILITY = 'Measure loss and latency across a series of ICMP probes.'
        MEMORY_CAPACITY = 'Query Windows-recognized RAM capacity.'
        MEMORY_MODULES = 'Inventory firmware-reported RAM modules.'
        MEMORY_WHEA = 'Query WHEA events without automatically assigning the cause to RAM.'
        MEMORY_PRIOR_TEST = 'Query the latest Windows-recorded memory result in the selected period.'
        MEMORY_LIVE_TEST = 'Record the offer to open native memory diagnostics.'
        SYS_OS_IDENTITY = 'Collect operating-system identity.'
        SYS_POWERSHELL = 'Identify the PowerShell execution environment.'
        SYS_HARDWARE = 'Inventory hardware information.'
        SYS_PRIVILEGES = 'Identify session privileges.'
        SYS_CAPABILITIES = 'Map available collection capabilities.'
    }
    if ($map.ContainsKey($CheckId)) { return $map[$CheckId] }
    return 'Record the selected-step result.'
}

# Returns each check's known limitation or impact to avoid conclusions beyond the evidence.
function Get-WdImpact {
    param([string]$Status)
    switch ($Status) {
        'PASS' { 'No issue is indicated within this check scope.' }
        'FAIL' { 'A failure condition was identified by this check; impact extent was not measured.' }
        'WARN' { 'A condition deserves investigation; operational impact is not confirmed.' }
        'COLLECTION_ERROR' { 'Collection failed; no conclusion can be made about the component.' }
        'INCONCLUSIVE' { 'There is insufficient evidence to conclude about the component.' }
        default { 'Not assessed in this run.' }
    }
}

# Reduces lengthy evidence for the interactive screen and directs the user to the complete TXT report.
function Get-WdEvidenceDisplay {
    param([string]$Evidence)
    # Translate known labels only. Preserve original native output separately.
    $map = @{
        'Devices enumerated:' = 'Dispositivos identificados:'
        'Signed-driver records inspected:' = 'Registros de assinatura inspecionados:'
        'Unsigned records:' = 'Registros sem assinatura:'
        'No Plug and Play device reported a non-zero ConfigManager error code.' = 'Nenhum dispositivo enumerado reportou código de erro de configuração diferente de zero.'
        'No error markers were found in the trailing portion of setupapi.dev.log.' = 'Nenhum marcador de erro encontrado na parte final de setupapi.dev.log.'
        'Error markers in the log tail:' = 'Marcadores de erro na parte final do log:'
        'Configured DNS servers:' = 'Servidores DNS configurados:'
        'Resolved:' = 'Nome resolvido:'
        'WMI build:' = 'Build informada pelo WMI:'
        'Device:' = 'Dispositivo:'
        'Key:' = 'Chave:'
        'Owner:' = 'Proprietário:'
        'Target:' = 'Destino:'
        'Purpose:' = 'Finalidade:'
        'Loss:' = 'Perda:'
        'Average:' = 'Média:'
        'Name:' = 'Nome:'
        'Description:' = 'Descrição:'
        'Link:' = 'Conexão:'
        'Addresses:' = 'Endereços:'
        'Gateways:' = 'Gateways:'
        'Command:' = 'Comando:'
        'Exit code:' = 'Código de saída:'
        'Timed out:' = 'Tempo limite excedido:'
        'Window: last ' = 'Janela: últimos '
        'Source:' = 'Fonte:'
        'Count:' = 'Quantidade:'
        'HTTP status:' = 'Status HTTP:'
        'Installed memory reported by Windows:' = 'Memória instalada informada pelo Windows:'
        'Execution: Administrator' = 'Execução: Administrador'
        'Execution: Standard user' = 'Execução: Usuário padrão'
        'Edition:' = 'Edição:'
        'ProductName found:' = 'ProductName encontrado:'
        'CurrentBuild found:' = 'CurrentBuild encontrado:'
        'No PendingFileRenameOperations value, CBS RebootPending key, or Windows Update RebootRequired key was found.' = 'Nenhum marcador conhecido de reinicialização foi encontrado.'
        'PendingFileRenameOperations is present.' = 'PendingFileRenameOperations está presente.'
        'PendingFileRenameOperations could not be read:' = 'Não foi possível ler PendingFileRenameOperations:'
        'Component Based Servicing RebootPending key exists.' = 'Chave CBS RebootPending encontrada.'
        'Windows Update RebootRequired key exists.' = 'Chave Windows Update RebootRequired encontrada.'
        'PagingFiles is missing or empty.' = 'PagingFiles ausente ou vazio.'
        'CrashDumpEnabled was not found.' = 'CrashDumpEnabled não encontrado.'
        'No IPv4 gateway was detected.' = 'Nenhum gateway IPv4 foi detectado.'
        'No local test destination was provided.' = 'Nenhum destino local foi informado.'
        'No IP-enabled adapter data was returned.' = 'Nenhum dado de adaptador com IP foi retornado.'
        'No connected or IP-enabled adapter was returned.' = 'Nenhum adaptador conectado ou com IP habilitado foi retornado.'
        'Storage provider:' = 'Provedor de armazenamento:'
        'Win32_DiskDrive status observed:' = 'Estado observado em Win32_DiskDrive:'
        'No storage-provider health record was returned.' = 'Nenhum registro de saúde do provedor de armazenamento foi retornado.'
        'No fixed volumes were returned.' = 'Nenhum volume fixo foi retornado.'
        'system proxy left unchanged' = 'Proxy do sistema mantido sem alterações.'
        'system proxy would be used:' = 'Proxy do sistema previsto:'
        'Collector detail:' = 'Detalhes da coleta:'
        'example.com did not resolve.' = 'Não foi possível resolver example.com.'
        'No MemoryDiagnostics-Results event 1201 or 1202 was found.' = 'Nenhum evento MemoryDiagnostics-Results 1201 ou 1202 encontrado.'
        'Latest result: event ' = 'Último resultado: evento '
        'Win32_PhysicalMemory returned no modules.' = 'Win32_PhysicalMemory não retornou módulos.'
        'setupapi.dev.log was not found.' = 'setupapi.dev.log não encontrado.'
        'The current session is not elevated.' = 'A sessão atual não é administrativa.'
        'Detected Windows version:' = 'Versão detectada do Windows:'
        'ICMP 1.1.1.1 loss:' = 'Perda ICMP 1.1.1.1:'
    }
    foreach ($line in ($Evidence -split '\r?\n')) {
        $value = $line
        foreach ($key in $map.Keys) {
            if ($value.StartsWith($key, [StringComparison]::Ordinal)) {
                $value = $map[$key] + $value.Substring($key.Length)
                break
            }
        }
        if ($value -match '^(Nome resolvido:|TCP .*?:|Tempo limite excedido:)') { $value = $value -creplace '\bTrue\b','Sim' -creplace '\bFalse\b','Não' }
        $value = $value -creplace '( -> )True$','$1Sim' -creplace '( -> )False$','$1Não'
        if ($value -match '^Nome resolvido: Sim (.+)$') { 'Resolução de nomes: Sim'; ('Domínio resolvido: ' + $Matches[1]); continue }
        if ($value -match '^Janela: últimos ') { $value = $value -replace ' days$',' dias' }
        $value
    }
}

# Shows an individual result at the detail level appropriate for current navigation.
function Show-WdCheckResult {
    param($Item, [switch]$Compact, [switch]$FullEvidence)
    $color = Get-WdStatusColor $Item.status
    Write-WdLine "[$(Get-WdStatusLabel $Item.status)] $(Get-WdCheckDisplayName $Item.check_id)" $color
    if ($Compact) { return }
    Write-WdLine "ID: $($Item.check_id) | Source: $($Item.source)" 'Gray' 4
    Write-WdLine "Indicative severity: $($Item.severity)" 'Gray' 4
    if ($null -ne $Item.duration_ms) { Write-WdLine "Measured duration: $($Item.duration_ms) ms" 'Gray' 4 }
    Write-WdLine 'Objective' 'Cyan' 4
    Write-WdLine $Item.objective 'White' 6
    Write-WdLine 'Collected information / evidence' 'Cyan' 4
    $lines = @(Get-WdEvidenceDisplay $Item.evidence)
    if ($lines.Count -eq 0 -or -not $Item.evidence) { Write-WdLine 'No evidence available.' 'Gray' 6 }
    else {
        $limit = [Math]::Min(10, $lines.Count)
        if ($FullEvidence) { $limit = $lines.Count }
        for ($i = 0; $i -lt $limit; $i++) { Write-WdLine $lines[$i] 'White' 6 }
        if ($lines.Count -gt $limit) { Write-WdLine "... $($lines.Count - $limit) more line(s). Use D for detail or E for the report." 'Gray' 6 }
    }
    Write-WdLine 'Result' 'Cyan' 4
    Write-WdLine $Item.interpretation $color 6
    Write-WdLine 'Impact / conclusion limitation' 'Cyan' 4
    Write-WdLine $Item.impact 'White' 6
    Write-WdLine 'Recommendation' 'Cyan' 4
    Write-WdLine $Item.recommendation 'White' 6
    Write-WdLine ''
}

# Shows counts by status for the selected diagnostic list.
function Show-WdCounts {
    param($Items)
    $c = Get-WdStatusCountsForResults $Items
    Write-WdLine "Results recorded   : $(@($Items).Count)"
    Write-WdLine "Conclusive results : $([int]$c.PASS + [int]$c.WARN + [int]$c.FAIL)"
    foreach ($key in @('PASS','WARN','FAIL','COLLECTION_ERROR','INCONCLUSIVE','SKIPPED','NOT_APPLICABLE')) {
        Write-WdLine ('{0,-23}: {1}' -f (Get-WdStatusLabel $key), $c[$key]) (Get-WdStatusColor $key)
    }
}

# Renders the overview, modules, or issues of an already in-memory report.
function Show-WdReportView {
    param($Report, [string]$LogPath, [string]$ModuleName = '', [switch]$Detailed, [switch]$Problems)
    Clear-WdScreen
    $all = @(Get-WdDiagnosticItems $Report.results)
    $items = @($all | Where-Object { -not $ModuleName -or $_.module -eq $ModuleName })
    $pre = @($Report.results | Where-Object { $_.check_id -eq 'MODULE_PREREQUISITES' -and (-not $ModuleName -or $_.module -eq $ModuleName) })
    $status = Get-WdRollupStatus @($items | ForEach-Object { $_.status })
    $title = 'Diagnostic result'
    if ($ModuleName) { $title = Get-WdModuleDisplayName $ModuleName }
    elseif (@($Report.modules).Count -eq 1) { $title = 'Result / ' + (Get-WdModuleDisplayName $Report.modules[0].name) }
    Write-WdTitle $title
    Write-WdLine "ID: $($Report.execution_id) | Scope: $($Report.scope)" 'Gray'
    Write-WdLine "Computer: $($Report.computer) | System: $($Report.operating_system)" 'Gray'
    $privilege = 'Standard user'; if ($Report.administrator) { $privilege = 'Administrator' }
    Write-WdLine "PowerShell: $($Report.powershell) | Execution: $privilege" 'Gray'
    Write-WdLine "Started: $($Report.started) | Total session duration: $($Report.duration)" 'Gray'
    if ($Report.event_window -and (-not $ModuleName -or (Test-WdModuleUsesEventPeriod $ModuleName))) {
        Write-WdLine "Historical-query period: $($Report.event_window)" 'Gray'
    }
    if ($ModuleName) {
        $current = @($Report.modules | Where-Object { $_.name -eq $ModuleName })
        if ($current.Count -and $null -ne $current[0].duration_ms) { Write-WdLine "Module duration: $($current[0].duration_ms) ms" 'Gray' }
    }
    Write-WdSection 'DIAGNOSTIC SUMMARY'
    Write-WdLine "Overall status: $(Get-WdStatusLabel $status)" (Get-WdStatusColor $status)
    Show-WdCounts $items
    if ($pre.Count) {
        Write-WdSection 'PREREQUISITES (excluded from diagnostic counts)'
        foreach ($p in $pre) {
            Write-WdLine "[$(Get-WdStatusLabel $p.status)] $(Get-WdModuleDisplayName $p.module)" (Get-WdStatusColor $p.status)
            if ($p.status -ne 'PASS' -or $Detailed) { Show-WdCheckResult $p -FullEvidence:$Detailed }
        }
    }
    $multi = (-not $ModuleName -and @($Report.modules).Count -gt 1)
    if ($multi) {
        Write-WdSection 'RESULTS BY MODULE'
        $n = 0
        foreach ($m in @($Report.modules)) {
            $n++
            $mItems = @(Get-WdDiagnosticItems (Get-WdReportModuleItems $Report $m.name))
            $elapsed = ''; if ($null -ne $m.duration_ms) { $elapsed = " | $($m.duration_ms) ms" }
            Write-WdLine "[$n] $(Get-WdModuleDisplayName $m.name) | $(Get-WdStatusLabel $m.status) | $($mItems.Count) result(s)$elapsed" (Get-WdStatusColor $m.status)
        }
    }
    foreach ($key in @('FAIL','WARN','COLLECTION_ERROR','INCONCLUSIVE','SKIPPED','NOT_APPLICABLE','PASS')) {
        if ($Problems -and $key -eq 'PASS') { continue }
        $group = @($items | Where-Object { $_.status -eq $key })
        if (-not $group.Count) { continue }
        Write-WdSection ("{0} ({1})" -f (Get-WdStatusLabel $key).ToUpperInvariant(), $group.Count) (Get-WdStatusColor $key)
        if ($key -eq 'PASS' -and $multi -and -not $Detailed) { Write-WdLine 'Use D or select a module to view passed results.' 'Gray'; continue }
        foreach ($item in $group) {
            if ($multi) { Write-WdLine (Get-WdModuleDisplayName $item.module) 'Gray' }
            $compact = ($key -eq 'PASS' -and $multi -and -not $Detailed)
            Show-WdCheckResult $item -Compact:$compact -FullEvidence:$Detailed
        }
    }
    Write-WdSection 'CONCLUSION'
    if ($status -eq 'PASS') { Write-WdLine 'No failure or warning was identified in applicable completed checks.' }
    elseif ($status -eq 'FAIL') { Write-WdLine 'Investigate confirmed failures and remaining results before concluding about the system.' }
    elseif ($status -eq 'WARN') { Write-WdLine 'There are items requiring attention. Review evidence and possible collection limitations.' }
    else { Write-WdLine 'The assessment contains limitations or incomplete checks; review the details.' }
    Write-WdLine 'WDS does not apply automatic repairs.' 'Gray'
    Write-WdSection 'TECHNICAL REPORT'
    if ($LogPath) { Write-WdLine "TXT saved: $LogPath" 'Green' }
    if (-not $LogPath) {
        Write-WdLine 'No report saved. Results are available in memory.' 'Gray'
    }
}

# Controls report navigation, including viewing and explicit TXT saving.
function Show-WdReportNavigation {
    param($Report, [string]$LogPath, [bool]$AllowRerun = $true)
    $moduleName = ''; $detail = $false; $problems = $false
    while ($true) {
        Show-WdReportView -Report $Report -LogPath $LogPath -ModuleName $moduleName -Detailed:$detail -Problems:$problems
        Write-WdSection 'NAVIGATION'
        if (@($Report.modules).Count -gt 1 -and -not $moduleName) {
            Write-WdLine "[1-$(@($Report.modules).Count)] View module"
        }
        if (-not $detail -or $problems) { Write-WdLine '[D] Show all details' }
        if (-not $problems) { Write-WdLine '[P] Show issues and limitations' }
        if ($moduleName -or $detail -or $problems) { Write-WdLine '[V] Return to overview' }
        Write-WdLine '[E] Reports'
        if ($AllowRerun) { Write-WdLine '[R] Rerun diagnostic' }
        Write-WdLine '[0 / ENTER] Return to source menu'
        $choice = (Read-WdOption 'Select an option').ToUpperInvariant()
        if ($choice -eq 'E') {
            Clear-WdScreen
            Write-WdTitle 'Diagnostic reports'
            Write-WdLine "ID: $($Report.execution_id)" 'Gray'
            Write-WdLine 'Options use results from the entire run.' 'Gray'
            Write-WdSection 'REPORTS'
            Write-WdLine '[L] View TXT (without saving)'
            Write-WdLine '[G] Save TXT'
            Write-WdLine '[0 / ENTER] Return to result'
            $choice = (Read-WdOption 'Select an option').ToUpperInvariant()
            if (-not $choice -or $choice -eq '0') { continue }
            if (@('L','G') -notcontains $choice) {
                Write-WdLine 'Invalid option.' 'Yellow'
                Read-WdOption 'Press Enter' | Out-Null
                continue
            }
        }
        switch ($choice) {
            '' { return 'BACK' }
            '0' { return 'BACK' }
            'D' { $detail = $true; $problems = $false }
            'P' { $problems = $true; $detail = $false }
            'V' { $moduleName = ''; $detail = $false; $problems = $false }
            'L' {
                Clear-WdScreen
                try {
                    $text = Format-WdTextReport $Report
                    foreach ($line in ($text -split '\r?\n')) { Write-WdLine $line }
                }
                catch { Write-WdLine "The report could not be displayed: $($_.Exception.Message)" 'Yellow' }
                Read-WdOption 'Press Enter to return to the result' | Out-Null
            }
            'G' {
                try {
                    $LogPath = Save-WdReport -Report $Report
                    $script:WdLastLogPath = $LogPath
                    Write-WdLine "TXT saved: $LogPath" 'Green'
                }
                catch { Write-WdLine "Failed to save TXT: $($_.Exception.Message)" 'Yellow' }
                Read-WdOption 'Press Enter to return to the result' | Out-Null
            }
            'R' {
                if ($AllowRerun -and (Read-WdOption 'Confirm a new run? [Y/N]') -eq 'Y') { return 'RERUN' }
            }
            default {
                $number = 0
                if ([int]::TryParse($choice, [ref]$number) -and $number -ge 1 -and $number -le @($Report.modules).Count) {
                    $moduleName = $Report.modules[$number - 1].name; $detail = $true; $problems = $false
                }
                else { Write-WdLine 'Invalid option.' 'Yellow'; Read-WdOption 'Press Enter' | Out-Null }
            }
        }
    }
}


# Lists and lets the user view recent TXT reports without modifying existing files.
function Show-WdHistory {
    while ($true) {
        Clear-WdScreen
        Write-WdTitle 'TXT report history'
        $dir = Join-Path $script:WdRoot 'reports'
        $files = @()
        if (Test-Path -LiteralPath $dir) {
            $files = @(Get-ChildItem -LiteralPath $dir -Filter 'WDS-*.txt' -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | Sort-Object LastWriteTime -Descending | Select-Object -First 20)
        }
        if (-not $files.Count) { Write-WdLine 'No reports found.' 'Gray' }
        else {
            Write-WdLine 'Up to 20 most recent reports.' 'Gray'
            for ($i = 0; $i -lt $files.Count; $i++) { Write-WdLine "[$($i + 1)] $($files[$i].Name) | $($files[$i].LastWriteTime.ToString('dd/MM/yyyy HH:mm:ss'))" }
        }
        Write-WdLine '[0] Return'
        $choice = Read-WdOption 'Select an option'
        if ($choice -eq '0' -or -not $choice) { return }
        $number = 0
        if ([int]::TryParse($choice,[ref]$number) -and $number -ge 1 -and $number -le $files.Count) {
            Clear-WdScreen
            try { foreach ($line in (Get-Content -LiteralPath $files[$number-1].FullName -Encoding UTF8 -ErrorAction Stop)) { Write-WdLine $line } }
            catch { Write-WdLine "The report could not be read: $($_.Exception.Message)" 'Yellow' }
        }
        else { Write-WdLine 'Invalid option.' 'Yellow' }
        Read-WdOption 'Press Enter to return' | Out-Null
    }
}

$entryName = [string]$MyInvocation.InvocationName
$entryLine = [string]$MyInvocation.Line
$dotSourced = $false
if ($entryName -eq ".") { $dotSourced = $true }
if ($entryLine -match '^\s*\.\s+') { $dotSourced = $true }
if (-not $dotSourced) {
    Start-WDS
}
