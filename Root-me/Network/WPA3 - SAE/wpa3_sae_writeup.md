# WPA3 - SAE (Root-Me)

## Challenge Info

* **Category:** Network / Simultaneous Authentication of Equals (SAE)
* **Points:** 90
* **File:** `ch33.zip` (`sae.pcap`)
* **Leaked Value:** `mask` (256-bit value leaked from `wpa_supplicant`)
* **Goal:** Decrypt the WPA3-SAE traffic capture using the leaked `mask` value and recover the flag.

## Background & Mathematical Analysis

In **WPA3-SAE** (Dragonfly handshake, **Group 19 / NIST P-256**), both the STA (client) and AP generate secret values `rand` and `mask`, then exchange public **Commit** values in plaintext:

$$
\text{scalar} = (\text{rand} + \text{mask}) \bmod q
$$

$$
\text{element} = -(\text{mask} \cdot PWE)
$$

Because a 256-bit `mask` value was leaked from one peer, we can completely bypass cracking the Wi-Fi passphrase:

1. Recover the secret `rand` value:
   $$\text{rand} = (\text{scalar}_{\text{own}} - \text{mask}) \bmod q$$
2. Recover the Password Element ($PWE$):
   $$PWE = (-\text{mask}^{-1} \bmod q) \cdot \text{element}_{\text{own}}$$
3. Compute the Shared Secret ($SS$):
   $$SS = \text{rand} \cdot (\text{scalar}_{\text{peer}} \cdot PWE + \text{element}_{\text{peer}})$$
4. Derive `keyseed`, `KCK`, and `PMK` using the x-coordinate of $SS$ ($K = SS_x$):
   $$\text{keyseed} = \text{HMAC-SHA256}(\text{salt}, K)$$
   $$KCK \parallel PMK = \text{KDF-SHA256}\big(\text{keyseed},\ \text{"SAE KCK and PMK"},\ (\text{scalar}_{\text{own}} + \text{scalar}_{\text{peer}}) \bmod q,\ 512\big)$$
   *(Since the capture uses Hunting-and-Pecking with `Status code: 0x0000`, `salt` is 32 zero bytes.)*
5. Verify `KCK` against both peers' **SAE Confirm** frames (`HMAC-SHA256(KCK, send_confirm || s_a || e_a || s_b || e_b)`).
6. Derive `PTK` (`KCK`, `KEK`, `TK`) from the `PMK` and the **EAPOL 4-way handshake** (`ANonce`, `SNonce`, `MAC_AP`, `MAC_STA`).
7. Decrypt the PCAP with `tshark` using the recovered `PMK`.

## Methodology

### 1. Extract SAE & EAPOL Frames

Using `extract.sh`, we unzip `ch33.zip` and extract the Authentication (`0x0b`) and `eapol` frames from `sae.pcap` to inspect the Commit/Confirm parameters and the 4-way handshake nonces.

* **Peer 1 (STA):** Frames `253` (Commit) & `258` (Confirm)
* **Peer 2 (AP):** Frames `256` (Commit) & `260` (Confirm)
* **EAPOL Handshake:** Frames `267` & `269` (providing `ANonce` and `SNonce`)

### 2. Recover `PMK` and `PTK`

Using the standalone C++17 solver **`script.cpp`** (compiled with OpenSSL `-lcrypto`), we test both peers as the potential owner of the leaked `mask`.

Both `Match own confirm` and `Match peer confirm` returned **`TRUE`** for **Peer 1 (STA)**, confirming that our recovered `PMK` is exact.

* **PMK:** `f56268eda645eddf0983a27e2371ccc1931d61a0be25a5cbd14d8660d0682973`
* **PMKID:** `164593e7d7d7a0e7e202dfbcc7e73e38`
* **KCK:** `b64d13c6fcf4e57ddaa0d2688a2bf9dd`
* **KEK:** `55132750885277b52e44023de5d8b15b`
* **TK:** `d8e56b646cb8252a016818304a720552`

### 3. Decrypt Traffic & Locate the Flag

Using **`decrypt.sh`**, we pass the recovered `PMK` directly to `tshark` to decrypt the 802.11 capture. Inspecting the protocol hierarchy reveals TCP traffic on stream `0` (`192.168.42.42:38212` $\rightarrow$ `192.168.42.1:56789`), where **Frame 644** carries 46 bytes of payload containing the flag.

## Flag

`SAE{REDACTED}`