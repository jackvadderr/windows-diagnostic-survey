# Windows Diagnostic Survey (WDS)

![Windows](https://img.shields.io/badge/Windows-0078D4) ![PowerShell](https://img.shields.io/badge/PowerShell-CLI-5391FE) ![MIT License](https://img.shields.io/badge/License-MIT-green)

**Windows Diagnostic Survey (WDS) is a portable Windows troubleshooting and diagnostic tool that runs directly in PowerShell without performing repairs or modifying system settings.**

## Quick start

### Run from GitHub

Open PowerShell on Windows in a directory where you have write permission, then run:

```powershell
irm https://raw.githubusercontent.com/jackvadderr/windows-diagnostic-survey/main/WDS.ps1 | iex
```

### Local execution

Open PowerShell in the project directory and run:

```powershell
.\WDS.ps1
```

You can also start a dedicated Windows PowerShell session:

```powershell
powershell.exe -NoProfile -File .\WDS.ps1
```

If execution policy blocks the script after you have reviewed it, use the bypass only for that process:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\WDS.ps1
```

In PowerShell 7:

```powershell
pwsh -NoProfile -File .\WDS.ps1
```

### Development and validation

Run the isolated test suite:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\WDS.Tests.ps1
```

Tests use controlled data and do not run real hardware, network, or Registry diagnostics.

## Features

- **System diagnostics:** integrity verification with SFC and DISM, Windows Registry inspection, and event analysis.
- **Hardware and devices:** inspection of drivers, Plug and Play devices, storage units, and RAM.
- **Network diagnostics:** adapters, IP addressing, ARP, gateway, LAN, DNS, TCP/HTTPS, and connection stability.
- **Environment configuration:** Windows, PowerShell, architecture, privileges, and available-capability identification.
- **Interpreted results:** classifications, evidence, impact, limitations, and recommendations, with failures and warnings highlighted.
- **Reports and history:** on-demand UTF-8 TXT reports and saved-report history.
- **Native CLI:** interactive English console experience, terminal colors, complete or per-module diagnostics, and no mandatory external dependencies.

## Contributing

Contributions and suggestions are welcome through GitHub issues and pull requests.

When reporting an issue, include the Windows and PowerShell versions, the affected module, observed and expected behavior, and relevant anonymized diagnostic evidence.

All new diagnostic checks must follow the universal result contract, distinguish data collection limitations from component failures, and preserve the diagnostic-only approach without performing automatic repairs.

## License

This project is distributed under the [MIT License](LICENSE).
