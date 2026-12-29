# FTP - authentication (Root-Me)

## Challenge Info
* **Category:** Network / Packet capture analysis
* **Points:** 5
* **Goal:** Recover the password used by the user in an authenticated FTP session.

---

## Analysis

At first glance, opening `ch1.pcap` in a text editor shows that it is **not** a standard binary PCAP file—it is a plain-text **Communications Trace** exported from an **IBM OS/400 (AS/400)** system.

### The Trap: EBCDIC vs. ASCII
In the trace output, the right-hand column attempts to decode the payload bytes as **EBCDIC** instead of **ASCII**. Because of this:
* The **Telnet** session on port `23` is a decoy; its credential values are intentionally redacted because the challenge specifically asks for the **FTP** password.
* The **FTP** control session on port `21` appears as garbled characters in the right-hand column, so we must read the **Hex** bytes directly and decode them as **ASCII**.

### Following the FTP Stream (Port 21)
Filtering for the FTP control session between the client and server. Credential-bearing endpoint details are omitted.

1. **Record 8 (Client $\rightarrow$ Server)**
    - **Hex:** `[REDACTED_CREDENTIAL_BYTES]`
    - **ASCII:** `USER [REDACTED_PASSWORD]\r\n`

2. **Record 9 (Server $\rightarrow$ Client)**
    - **Hex:** `33 33 31 20 45 6E 74 65 72 20 70 61 73 73 77 6F 72 64 2E 0D 0A`
    - **ASCII:** `331 Enter password.\r\n`

3. **Record 11 (Client $\rightarrow$ Server)**
    - **Hex:** `[REDACTED_CREDENTIAL_BYTES]`
    - **ASCII:** `PASS [REDACTED_PASSWORD]\r\n`

4. **Record 13 (Server $\rightarrow$ Client)**
    - **Hex:** `[REDACTED_SERVER_RESPONSE_BYTES]`
    - **ASCII:** `230 [REDACTED_PASSWORD] logged on.\r\n`

### Quick Verification (Python)
```python
data = {
    "Record 9": "33333120456E7465722070617373776F72642E0D0A",
}

for rec, hex_str in data.items():
    print(f"{rec}: {bytes.fromhex(hex_str).decode('ascii').strip()}")
```

---

## Flag / Password
The FTP password was recovered from the client’s `PASS` command. The credential value and corresponding packet bytes are intentionally redacted:

**`[REDACTED_PASSWORD]`**