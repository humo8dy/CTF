# PNG - EMD (Exploiting Modification Direction)

* **Category:** Steganography / Forensics
* **Points:** 45
* **File:** `ch26.png`

---

## 1. Challenge Overview & Given Clues

The challenge describes an intercepted postcard image (`ch26.png`) that hides a secret message using the **EMD (Exploiting Modification Direction)** steganography algorithm.

From the challenge description, I have the following clues:
* **Pixel group size ($n$):** `2`
* **Hidden message length:** `892` characters
* **Grouping direction:** Horizontal along the x-axis (two consecutive pixels at a time, row by row)
* **Secret key:** None (no random permutation of pixels, so extraction starts directly from pixel `(0, 0)`)

---

## 2. Understanding EMD (Exploiting Modification Direction)

EMD is a steganography method that hides secret data inside groups of $n$ pixels by making very small changes (usually $\pm 1$ to at most one pixel per group). Because the change is tiny, the image looks almost identical to the original.

For a group of $n$ pixels, each group encodes **one digit in base $M$**, where:

$$M = 2n + 1$$

Since the clue tells me that $n = 2$:

$$M = 2(2) + 1 = 5$$

This means every pair of consecutive pixels $(g_1, g_2)$ stores a single **base-5 digit** (a value from `0` to `4`). To extract that digit, I use the standard EMD extraction formula:

$$f(g_1, g_2) = (1 \cdot g_1 + 2 \cdot g_2) \bmod 5$$

### How do base-5 digits become text?
After extracting the stream of base-5 digits, I still need to convert them back into readable characters (bytes). Since different implementations encode base-5 digits differently, I tested the most common methods:
1. **4 digits per byte:** $5^4 = 625 \ge 256$, enough for any full 8-bit byte.
2. **3 digits per character:** $5^3 = 125$, covering ASCII values `0..124` (standard letters, digits, spaces, and most punctuation).
3. **Whole message as one big base-5 integer:** Converting the entire digit sequence directly into bytes.
4. **Block encoding ($K$ digits $\to$ $L$ bits):** Packing groups of base-5 digits into fixed bit chunks.

---

## 3. Step-by-Step Solution

### Step 1: Write the C++ Solver
I wrote a C++17 solver (`solve.cpp`) using `libpng` to:
1. Inspect the PNG metadata (color mode, bit depth, channels, and dimensions) without blindly converting the image.
2. Extract base-5 digits from consecutive horizontal pixel pairs using both `(g1 + 2*g2) % 5` and `(2*g1 + g2) % 5`.
3. Automatically test the common base-5 decoding schemes and score the results by the percentage of printable ASCII characters.

You can find the full source code in `solve.cpp`.

### Step 2: Compile the Solver
Make sure `libpng` is installed on your system (for example, `sudo pacman -S libpng` on Arch Linux or `sudo apt install libpng-dev` on Debian/Ubuntu), then compile:

```bash
g++ -O2 -std=c++17 -Wall -Wextra solve.cpp -lpng -o solve
```

### Step 3: Run the Solver on `ch26.png`
```bash
./solve ch26.png
```

---

## 4. Output

```text
libpng warning: iCCP: profile 'ICC Profile': 'RGB ': RGB color space not permitted on grayscale PNG
[*] Mode: GRAY (L), Bit depth: 8, Channels: 1, Size: 960x607 (total pixels: 582720)
[*] L, (g1+2g2)%5 | first 16: [3, 0, 1, 3, 4, 2, 1, 1, 2, 4, 2, 1, 4, 3, 2, 1] | counts[:4000]: {0: 600, 1: 941, 2: 727, 3: 606, 4: 1126}

[+] HIT (100.0% printable) => L, (g1+2g2)%5 | 3d/byte MSB
La ou l'ocean s'aventure si loin au coeur des terres, le Parc naturel regional du Golfe du Morbihan demeure un espace ouvert aux influences multiples qui revendique avec fierte ses racines et sa culture.   Inscrit au Club des plus belles baies du monde, le Golfe du Morbihan abrite une quarantaine d'iles blotties dans une petite mer interieure de 5 km de large sur 21 km de long. Il s'ouvre sur l'Atlantique par un goulot d'un kilometre de large situe entre Port-Navalo et Locmariaquer. Nichee au fond de la baie, la ville de Vannes est a 25 kilometres de l'ocean.  Toute l'annee, vous pouvez embarquer sur un bateau de croisiere pour decouvrir le Golfe du Morbihan par la mer. Prenez le large sur un voilier du patrimoine pour mieux ressentir le roulis et le tangage de Mor Br\z, cette vaste baie qui epouse les flancs meridionaux du Morbihan. Bien joue : Le flag est [REDACTED]
```

*(Note: I omitted the lower-scoring noise outputs from the other decoding attempts for clarity.)*

---

## 5. Analysis

* **Image Format:** `ch26.png` is an 8-bit grayscale (`GRAY (L)`) image with dimensions `960x607` (`582,720` pixels). Since the width `960` is even, every row divides cleanly into `480` pixel pairs with no leftover pixels.
* **Extraction Formula:** The standard EMD formula $f(g_1, g_2) = (g_1 + 2g_2) \bmod 5$ produced the exact hidden message.
* **Encoding Scheme:** Each character is encoded as **3 base-5 digits (MSB-first)**:
  \\(\text{char} = d_0 \cdot 25 + d_1 \cdot 5 + d_2\\)
  * This also explains why the French text has no accented characters (`La`, `ocean`, `fierte`): 3 base-5 digits can only represent values from `0` to `124` ($5^3 - 1$).
* **Total Data Used:** With `892` characters and `3` digits per character, the message uses `2,676` base-5 digits, which equals `5,352` pixels starting from the top-left corner of the image.
* **Minor Character Glitch:** The decoded text contains `Mor Br\z` instead of `Mor Braz`. In ASCII, `\` is `92` and `a` is `97`—a difference of `5`, meaning the middle base-5 digit was off by `1`. This does not affect the flag at the end of the message.

---

## 6. Flag

```text
[REDACTED]
```