# browser-data-extractor

Browser password extraction for authorized security research and laboratory environments.

---

## Overview

Two scripts available for Windows — pick whichever fits your environment:

| Script | Language | Dependency |
|--------|----------|------------|
| `chrome_xtract_win.py` | Python 3.10+ | `pip install cryptography` |
| `chrome_xtract_win.ps1` | PowerShell 5.1+ | None (built-in Windows APIs only) |

Both support **Google Chrome** and **Mozilla Firefox**, handle v10 (DPAPI) and v20 (App-Bound Encryption), and produce identical output.

> **For authorized penetration testing, red team operations, and security research only.**  
> Do not use on systems you do not own or have explicit written permission to test.

---

## Supported Browsers

| Key       | Browser         |
|-----------|-----------------|
| `chrome`  | Google Chrome   |
| `firefox` | Mozilla Firefox |

---

## Extracted Data

| Source                | Description                             |
|-----------------------|-----------------------------------------|
| Chrome `Login Data`   | Saved usernames and decrypted passwords |
| Firefox `logins.json` | Saved usernames and decrypted passwords |

---

## Encryption Support

| Browser | Version | Method                             | Privilege Needed       |
|---------|---------|------------------------------------|------------------------|
| Chrome  | v10     | DPAPI (current-user scope)         | Normal user            |
| Chrome  | v20     | App-Bound Encryption (ABE)         | Administrator / SYSTEM |
| Firefox | --      | NSS / PK11SDR_Decrypt via nss3.dll | Normal user            |

Chrome 127+ uses v20 (ABE) by default. Both scripts auto-detect the version and handle the full two-round DPAPI + NCrypt + AES-GCM decryption chain automatically.

---

## Requirements

- **OS**: Windows 10 / 11
- **Privilege**: User-level for Firefox and Chrome v10; **Administrator** for Chrome v20 (ABE)
- **Firefox**: Mozilla Firefox must be installed (nss3.dll loaded from install directory)

**Python script only:**

```
pip install cryptography
```

**PowerShell script:** No external dependencies. Uses only built-in Windows DLLs:
- `winsqlite3.dll` -- built into Windows 10 / 11 (no download needed)
- `ncrypt.dll`, `bcrypt.dll` -- built-in Windows crypto
- `nss3.dll` -- loaded from Firefox install directory (Firefox mode only)

---

## Python Script -- chrome_xtract_win.py

### Usage

```
python chrome_xtract_win.py -Browser <browser> [options]
```

### Arguments

| Argument      | Required | Description                                     |
|---------------|----------|-------------------------------------------------|
| `-Browser`    | Yes      | `chrome` or `firefox`                           |
| `-Output`     | No       | Save output to file (`.json` / `.csv` / `.txt`) |
| `-Verbose`    | No       | Enable verbose / debug output                   |
| `-HideBanner` | No       | Suppress the ASCII banner                       |

### Examples

**1. Extract passwords from Chrome**

```bash
python chrome_xtract_win.py -Browser chrome
```

**2. Extract passwords from Firefox**

```bash
python chrome_xtract_win.py -Browser firefox
```

**3. Save Chrome passwords as JSON**

```bash
python chrome_xtract_win.py -Browser chrome -Output passwords.json
```

**4. Save Firefox passwords as CSV**

```bash
python chrome_xtract_win.py -Browser firefox -Output passwords.csv
```

**5. Verbose run, suppress banner**

```bash
python chrome_xtract_win.py -Browser chrome -Verbose -HideBanner
```

---

## PowerShell Script -- chrome_xtract_win.ps1

No Python required. Runs entirely via PowerShell and built-in Windows DLLs.  
Auto-elevates via UAC when Administrator rights are needed (Chrome v20).  
Run without arguments to see the built-in help menu.

### Usage

```
.\chrome_xtract_win.ps1 -Browser <browser> [options]
.\chrome_xtract_win.ps1             <- show help
.\chrome_xtract_win.ps1 -Help       <- show help
```

### Arguments

| Argument       | Required | Description                                     |
|----------------|----------|-------------------------------------------------|
| `-Browser`     | Yes      | `chrome` or `firefox`                           |
| `-Output`      | No       | Save output to file (`.json` / `.csv` / `.txt`) |
| `-VerboseMode` | No       | Enable verbose / debug output                   |
| `-HideBanner`  | No       | Suppress the ASCII banner                       |
| `-Help`        | No       | Show help and usage information                 |

### Examples

**1. Extract passwords from Chrome**

```powershell
.\chrome_xtract_win.ps1 -Browser chrome
```

**2. Extract passwords from Firefox**

```powershell
.\chrome_xtract_win.ps1 -Browser firefox
```

**3. Save Chrome passwords as JSON**

```powershell
.\chrome_xtract_win.ps1 -Browser chrome -Output passwords.json
```

**4. Save Firefox passwords as CSV**

```powershell
.\chrome_xtract_win.ps1 -Browser firefox -Output passwords.csv
```

**5. Verbose run, suppress banner**

```powershell
.\chrome_xtract_win.ps1 -Browser chrome -VerboseMode -HideBanner
```

**6. Show help**

```powershell
.\chrome_xtract_win.ps1 -Help
```

### Execution Policy

If scripts are blocked, run:
```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy Bypass
```

Or launch directly:
```powershell
powershell -ExecutionPolicy Bypass -File .\chrome_xtract_win.ps1 -Browser chrome
```

---

## Output Formats

| Format  | Extension | Notes                                       |
|---------|-----------|---------------------------------------------|
| JSON    | `.json`   | Array of password objects; easy to parse    |
| CSV     | `.csv`    | Profile, URL, Username, Password columns    |
| Text    | `.txt`    | Human-readable, one entry per block         |
| Console | --        | Formatted table printed to stdout (default) |

---

## Multi-Profile Support

Both scripts automatically discover and scan all browser profiles. Results from all profiles are aggregated into a single output.

- **Chrome**: scans all directories under `User Data\` that contain a `Login Data` file
- **Firefox**: scans all directories under `%APPDATA%\Mozilla\Firefox\Profiles\` that contain a `logins.json` file

---

## Technical Notes

- Chrome's SQLite `Login Data` is locked while the browser is running. Both scripts copy it to a temp file before querying, then delete the copy.
- Chrome v20 decryption requires impersonating `NT AUTHORITY\SYSTEM` via token duplication and NCrypt key access -- run as Administrator.
- Firefox decryption uses `nss3.dll` from the Firefox installation directory. NSS is initialized per-profile and shut down cleanly between profiles.
- The PowerShell script uses `winsqlite3.dll` which is built into Windows 10 / 11 -- no external SQLite download required.
- The PowerShell script compiles C# types only once per session. Re-running in the same PowerShell window reuses the already-loaded types without error.

---

## Disclaimer

This tool is intended **exclusively** for:
- Authorized penetration testing engagements
- Red team / purple team lab exercises
- Digital forensics and incident response (DFIR) on systems with proper authorization
- Security research in controlled environments

Unauthorized use against systems you do not own or have explicit permission to test is illegal under the Computer Fraud and Abuse Act (CFAA), the Computer Misuse Act (CMA), and equivalent laws worldwide. The author assumes no liability for misuse.

---

## License

MIT -- see [LICENSE](LICENSE)
