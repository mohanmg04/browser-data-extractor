<div align="center">

# 🔐 Browser Data Extractor

**Windows credential extraction for Google Chrome and Mozilla Firefox**

[![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white)](#requirements)
[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?style=for-the-badge&logo=powershell&logoColor=white)](#chrome_xtract_winps1)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](#chrome_xtract_winpy)
[![License](https://img.shields.io/badge/License-MIT-22C55E?style=for-the-badge)](#license)

> For authorized security research, penetration testing, and laboratory environments only.

</div>

---

## ✨ Overview

Two standalone Windows scripts with the same core capabilities:

| Script | Language | Dependencies | Best For |
|--------|----------|--------------|----------|
| **`chrome_xtract_win.ps1`** | PowerShell 5.1+ | None — built-in Windows APIs only | Windows / WinRM / Evil-WinRM |
| **`chrome_xtract_win.py`** | Python 3.10+ | `pip install cryptography` | Cross-platform Python workflows |

Both scripts extract saved passwords from **Google Chrome** and **Mozilla Firefox** and support:

- Chrome **v10** DPAPI encryption
- Chrome **v20** App-Bound Encryption (ABE), including Chrome 157+ **flag 4**
- Firefox **NSS** decryption via `nss3.dll`
- Multi-profile discovery
- Console tables + **JSON / CSV / TXT** output
- **32-bit / 64-bit** Firefox/NSS handling with `-Use32Bit`
- Non-interactive **WinRM / SSH** sessions without UAC hangs

---

## 🌐 Supported Browsers

| Browser Key | Browser | Chrome v10 | Chrome v20 (ABE) | Firefox NSS |
|-------------|---------|:----------:|:----------------:|:-----------:|
| `chrome` | Google Chrome | ✅ | ✅ | — |
| `firefox` | Mozilla Firefox | — | — | ✅ |

---

## 🔐 Encryption Support

| Browser | Format | Method | Privileges Needed |
|---------|--------|--------|-------------------|
| Chrome | `v10` | Windows DPAPI (current-user scope) | Normal user |
| Chrome | `v20` | App-Bound Encryption (two-round DPAPI + NCrypt + AES-GCM) | Administrator / SYSTEM |
| Firefox | NSS | `PK11SDR_Decrypt` via `nss3.dll` | Normal user |

### Chrome v20 key-blob flags

| Flag | Chrome Versions | Key Used |
|:----:|-----------------|----------|
| `1` | Chrome 127–132 | Built-in AES-256-GCM |
| `2` | Chrome 133–136 | Built-in ChaCha20-Poly1305 |
| `3` | Chrome 137–156 | CNG `Google Chromekey1` + XOR |
| `4` | Chrome 157+ | CNG `Google Chromekey2` + XOR |
| `98` | Edge / derived Chromium | CNG `Google Chromekey1` + XOR |

Both scripts auto-detect the flag and apply the correct decryption path automatically.

---

## 📋 Requirements

### All scripts

- **OS:** Windows 10 / 11
- **Firefox mode:** Firefox must be installed (`nss3.dll` is loaded from its install directory)

### `chrome_xtract_win.ps1`

- Windows PowerShell 5.1 or PowerShell 7+
- No external modules or downloads
- Uses built-in Windows components:
  - `winsqlite3.dll`
  - `ncrypt.dll`, `bcrypt.dll`
  - `nss3.dll` (Firefox mode only)

### `chrome_xtract_win.py`

**Install the Python dependency**

```bash
pip install cryptography
```

---

## ⚡ Quick Start

### PowerShell

#### Chrome

```powershell
.\chrome_xtract_win.ps1 -Browser chrome
```

#### Firefox

```powershell
.\chrome_xtract_win.ps1 -Browser firefox
```

### Python

#### Chrome

```bash
python chrome_xtract_win.py -Browser chrome
```

#### Firefox

```bash
python chrome_xtract_win.py -Browser firefox
```

> **PowerShell tip:** Always run from the current folder using `.\` or `./`. Typing only `chrome_xtract_win.ps1` gives `CommandNotFoundException` because PowerShell does not search the current directory automatically.

---

## ⚙️ `chrome_xtract_win.ps1`

PowerShell extractor built strictly on built-in Windows APIs.

### Usage

#### Run with options

```powershell
.\chrome_xtract_win.ps1 -Browser <browser> [options]
```

#### Show built-in help

```powershell
.\chrome_xtract_win.ps1
```

#### Show `-Help`

```powershell
.\chrome_xtract_win.ps1 -Help
```

### Options

| Option | Required | Description |
|--------|:--------:|-------------|
| `-Browser` | Yes | `chrome` or `firefox` |
| `-Output` | No | Save results to `.json`, `.csv`, or `.txt` |
| `-VerboseMode` | No | Show detailed debug output |
| `-HideBanner` | No | Suppress the ASCII banner |
| `-NoElevate` | No | Skip UAC elevation (useful over WinRM/SSH) |
| `-Use32Bit` | No | Relaunch under 32-bit PowerShell (`SysWOW64`) |
| `-Help` | No | Show help and usage information |

### Examples

#### 1. Extract passwords from Chrome

```powershell
.\chrome_xtract_win.ps1 -Browser chrome
```

#### 2. Extract passwords from Firefox

```powershell
.\chrome_xtract_win.ps1 -Browser firefox
```

#### 3. Save Chrome results as JSON

```powershell
.\chrome_xtract_win.ps1 -Browser chrome -Output passwords.json
```

#### 4. Save Firefox results as CSV

```powershell
.\chrome_xtract_win.ps1 -Browser firefox -Output passwords.csv
```

#### 5. Verbose mode without banner

```powershell
.\chrome_xtract_win.ps1 -Browser chrome -VerboseMode -HideBanner
```

#### 6. 32-bit Firefox / NSS

```powershell
.\chrome_xtract_win.ps1 -Browser firefox -Use32Bit
```

#### 7. WinRM / Evil-WinRM friendly

```powershell
.\chrome_xtract_win.ps1 -Browser firefox -NoElevate
```

### Execution policy

#### Allow scripts for the current user

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy Bypass
```

#### Bypass for a single run

```powershell
powershell -ExecutionPolicy Bypass -File .\chrome_xtract_win.ps1 -Browser chrome
```

### WinRM / Evil-WinRM usage

Over WinRM there is no interactive desktop for UAC prompts. The script detects non-interactive sessions and continues as the current user instead of hanging or looping.

#### Run over Evil-WinRM

```powershell
*Evil-WinRM* PS C:\Users\user\Documents> .\chrome_xtract_win.ps1 -Browser firefox -Use32Bit
```

- Firefox works as a normal user.
- Chrome v20 requires an Administrator / SYSTEM context.
- Chrome v10 works as a normal user.

#### Manual SysWOW64 launch

```powershell
C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe -ExecutionPolicy Bypass -File .\chrome_xtract_win.ps1 -Browser firefox -Output passwords.json
```

---

##  `chrome_xtract_win.py`

Python implementation with the same Chrome/Firefox feature set.

### Usage

#### Run with options

```bash
python chrome_xtract_win.py -Browser <browser> [options]
```

### Options

| Option | Required | Description |
|--------|:--------:|-------------|
| `-Browser` | Yes | `chrome` or `firefox` |
| `-Output` | No | Save results to `.json`, `.csv`, or `.txt` |
| `-Verbose` | No | Show detailed debug output |
| `-HideBanner` | No | Suppress the ASCII banner |
| `-NoElevate` | No | Accepted for compatibility; run from an elevated shell for Chrome v20 |
| `-Use32Bit` | No | Relaunch with 32-bit Python if available |

### Examples

#### 1. Extract passwords from Chrome

```bash
python chrome_xtract_win.py -Browser chrome
```

#### 2. Extract passwords from Firefox

```bash
python chrome_xtract_win.py -Browser firefox
```

#### 3. Save Chrome results to JSON

```bash
python chrome_xtract_win.py -Browser chrome -Output passwords.json
```

#### 4. Save Firefox results to CSV

```bash
python chrome_xtract_win.py -Browser firefox -Output passwords.csv
```

#### 5. Verbose mode without banner

```bash
python chrome_xtract_win.py -Browser chrome -Verbose -HideBanner
```

#### 6. 32-bit Firefox / NSS

```bash
python chrome_xtract_win.py -Browser firefox -Use32Bit
```

> **Chrome v20 note:** Run Python as Administrator so the script can impersonate `NT AUTHORITY\SYSTEM` for DPAPI and NCrypt. Chrome v10 and Firefox work as a normal user.

---

## 🧩 32-Bit / 64-Bit Support

Firefox decryption loads `nss3.dll` in-process, so the host process bitness must match Firefox.

A mismatch produces:

```text
0x8007000B (BadImageFormatException) on NSS_Init
```

### PowerShell script

- `-Use32Bit` relaunches under `SysWOW64\WindowsPowerShell\v1.0\powershell.exe`.
- The script reads `firefox.exe` / `nss3.dll` PE headers and automatically relaunches under matching bitness when needed.
- Handles 32-bit and 64-bit Firefox, including locating 64-bit Firefox from a 32-bit process via `Sysnative`.

### Python script

- `-Use32Bit` searches for an installed 32-bit Python and relaunches if found.
- Firefox mode auto-detects `nss3.dll` / `firefox.exe` bitness and relaunches when a matching Python exists.
- If no 32-bit Python exists, it prints a warning and continues with the current interpreter.

---

## 📤 Output Formats

| Format | Extension | Description |
|--------|-----------|-------------|
| Console table | — | Default formatted output |
| JSON | `.json` | Array of extracted credential objects |
| CSV | `.csv` | `Profile, URL, Username, Password` columns |
| TXT | `.txt` | Human-readable blocks |

The output format is selected automatically from the file extension given to `-Output` / `--Output`.

#### Example CSV

```csv
"Profile","URL","Username","Password"
"Default","https://example.com/","alice","ExamplePassword123"
```

---
## 🚑 Troubleshooting

| Problem | Fix |
|---------|-----|
| `The term 'chrome_xtract_win.ps1' is not recognized` | Run with `.\chrome_xtract_win.ps1` or `./chrome_xtract_win.ps1`. |
| `0x8007000B` / `BadImageFormatException` on `NSS_Init` | Bitness mismatch — use `-Use32Bit` or matching 32/64-bit PowerShell/Python. |
| `Admin or SYSTEM rights required for v20` | Run as Administrator; Chrome v20 requires SYSTEM impersonation. |
| UAC prompt or loop over WinRM | Use `-NoElevate`; non-interactive sessions are detected automatically. |
| `Local State not found` | Chrome is not installed for the current user or wrong user context. |
| AES-GCM auth-tag failure (`0xC000A002`) | Ensure the latest script is used; key-blob flag 4 (Chrome 157+) is supported. |
| `No saved passwords found` | Browser has no saved credentials or the profile was inaccessible; run verbose mode. |
| `No 32-bit Python found` | Install 32-bit Python or use `chrome_xtract_win.ps1 -Use32Bit`. |
| Missing Python module | Run `pip install cryptography`. |

---

## ⚠️ Disclaimer

This toolkit is intended **exclusively** for:

- Authorized penetration testing engagements
- Red-team / purple-team laboratory exercises
- Digital forensics and incident response with proper authorization
- Security research in controlled environments

Unauthorized use against systems you do not own or have explicit written permission to test is illegal under the Computer Fraud and Abuse Act (CFAA), the Computer Misuse Act (CMA), and equivalent laws worldwide. The author assumes no liability for misuse.

---

## 📄 License

MIT License — see [LICENSE](LICENSE).
