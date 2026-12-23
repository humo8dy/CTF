<div align="center">

# ⚡ CTF & Cybersecurity Write-ups

**A practical collection of Capture The Flag write-ups, security research notes, and supporting tools.**

[![CyberTalents](https://img.shields.io/badge/Platform-CyberTalents-00d084?style=for-the-badge&logo=hackthebox&logoColor=white)](https://cybertalents.com/) [![Root-Me](https://img.shields.io/badge/Platform-Root--Me-8B5CF6?style=for-the-badge)](https://www.root-me.org/)
[![Focus](https://img.shields.io/badge/Focus-Offensive%20%26%20Defensive%20Security-7c3aed?style=for-the-badge)](#-areas-of-study)
[![Documentation](https://img.shields.io/badge/Docs-Markdown-0ea5e9?style=for-the-badge&logo=markdown&logoColor=white)](#-repository-structure)

</div>

---

## 🧭 About

This repository documents my hands-on learning through cybersecurity challenges and CTF labs on **CyberTalents and Root-Me**. Each write-up aims to explain the investigation process, the technical reasoning behind the findings, and the lessons learned—not just the final result.

The collection includes web security, binary exploitation, malware reverse engineering, digital forensics, threat hunting, network traffic analysis, Wi-Fi security, steganography, and vulnerable machine exercises.

> **Learning-focused documentation:** challenge flags and sensitive challenge answers are intentionally redacted. The technical methodology and supporting evidence are retained wherever possible.

## 🧪 Areas of Study

| Area | What you'll find | Write-ups |
|---|---|---|
| [Web Security](Cybertalents/Web/README.md) | Web enumeration, application logic flaws, injection, upload handling, and access control | 6 |
| [Exploitation](Cybertalents/Exploitation/README.md) | Binary exploitation concepts and exploit development | 1 |
| [Malware Reverse Engineering](Cybertalents/Malware%20Reverse%20Engineering/README.md) | Static analysis, reversing, key recovery, and executable analysis | 11 |
| [Digital Forensics](Cybertalents/Digital%20Forensics/README.md) | Artifact analysis, memory/disk investigation, and evidence extraction | 3 |
| [Threat Hunting](Cybertalents/%20Threat%20Hunting%20/README.md) | Detection engineering, log analysis, and adversary behavior | 2 |
| [Machines](Cybertalents/Machines/README.md) | Enumeration, initial access, and privilege escalation in lab machines | 3 |

*Counts in the CyberTalents table reflect the currently indexed challenge write-ups and may change as the collection grows.*

### Root-Me collection

| Challenge | Category | Points | Focus |
|---|---|---:|---|
| [FTP - authentication](Root-me/Network/FTP%20-%20authentication/ftp_authentication_writeup.md) | Network | 5 | Packet-trace interpretation and FTP authentication analysis |
| [WPA3 - SAE](Root-me/Network/WPA3%20-%20SAE/wpa3_sae_writeup.md) | Network | 90 | WPA3-SAE key derivation and capture decryption |
| [PNG - EMD](Root-me/Steganography/PNG%20-%20EMD/png_emd_writeup.md) | Steganography | 45 | PNG analysis and EMD extraction with C++17 |

Root-Me source folders also keep supporting files, including the standalone C++ helpers used by the WPA3-SAE and PNG-EMD investigations.

## 🗂️ Repository Structure

```text
.
├── README.md
├── CONTRIBUTING.md
├── WRITEUP_TEMPLATE.md
├── Cybertalents/
│   ├── Web/
│   ├── Exploitation/
│   ├── Malware Reverse Engineering/
│   ├── Digital Forensics/
│   ├── Threat Hunting/
│   └── Machines/
└── Root-me/
    ├── Network/
    └── Steganography/
```

Each challenge directory keeps its write-up and relevant supporting files together. Scripts and proof-of-concept files are kept separate from the explanatory documentation.

## 🛠️ Tools & Technologies

Tools vary by challenge and may include:

- **Web assessment:** curl, browser developer tools, Burp Suite
- **Reverse engineering:** Ghidra, radare2, strings, file
- **Exploitation:** Python, pwntools, GDB
- **Forensics & hunting:** command-line analysis, event logs, artifact parsers
- **Automation:** Python, Bash, and C/C++

Only tools actually used in a specific challenge are listed in that challenge's write-up.

## 📚 Write-up Format

Write-ups are organized around a repeatable workflow:

1. Challenge context and objective
2. Initial reconnaissance and environment observations
3. Step-by-step investigation with relevant commands
4. Important output and interpretation
5. Root cause or technical explanation
6. Defensive recommendations and lessons learned

See the [write-up template](WRITEUP_TEMPLATE.md) and [contribution guidelines](CONTRIBUTING.md).

## ⚖️ Disclaimer

All material is published for educational purposes and is based on authorized CTF challenges, intentionally vulnerable labs, or systems for which testing permission was granted. Do not use techniques against systems without explicit authorization.

Challenge names, platforms, and third-party tools belong to their respective owners. This repository is an independent learning portfolio and is not affiliated with CyberTalents or any other platform.

---

<div align="center">

**Document the process. Understand the weakness. Learn the defense.**

</div>
