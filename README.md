# Assignment 1 — Secure Client/Server Message Exchange

**Roll Number:** 86  
**Student Name:** Rishi Raj Jaiswal

## Assigned algorithms

For roll number 86:

- `86 % 3 = 2` → **Simplified IDEA**
- `86 % 2 = 0` → **RSA**
- Hashing → **Whirlpool**

The project therefore implements:

1. Simplified IDEA for message encryption/decryption.
2. RSA for secret-key encryption and digital signatures.
3. Whirlpool implemented from scratch for message hashing.

## Important source specification

The Simplified IDEA implementation follows the supplied Nick Hoffman specification:

- 16-bit plaintext/ciphertext block.
- 32-bit key.
- Four complete rounds and a final half-round.
- Nibble XOR, addition modulo 16 and multiplication modulo 17.
- 28 encryption subkeys.
- Six-bit cyclic key rotation.
- Dedicated decryption-key schedule.

The supplied paper's published example is also implemented as a test:

```text
Plaintext : 1001110010101100
Key       : 11011100011011110011111101011001
Ciphertext: 1011101101001011
```

## Project structure

```text
Assignment_1_86/
│
├── client.py
├── server.py
├── simplified_idea.py
├── rsa.py
├── whirlpool.py
├── utils.py
├── config.py
├── requirements.txt
├── README.md
│
├── tests/
│   ├── test_simplified_idea.py
│   ├── test_rsa.py
│   ├── test_whirlpool.py
│   └── run_tests.py
│
└── screenshots/
    └── README.txt
```

## File responsibilities

### `simplified_idea.py`

Contains the complete Simplified IDEA implementation:

- nibble multiplication modulo 17
- nibble addition modulo 16
- additive inverse
- multiplicative inverse
- 32-bit key schedule
- encryption subkeys
- decryption subkeys
- 4 complete encryption/decryption rounds
- final half-round
- byte-message padding
- byte-message encryption/decryption
- intermediate round traces

### `rsa.py`

Contains RSA implemented without a cryptography library:

- GCD
- extended Euclidean algorithm
- modular inverse
- Miller-Rabin primality test
- prime generation
- RSA key generation
- RSA encryption/decryption
- RSA digital signature
- RSA signature verification

The default project uses 384-bit primes, producing a roughly 768-bit modulus. This is sufficient to represent a 512-bit Whirlpool digest while keeping the educational demo reasonably fast.

### `whirlpool.py`

Contains Whirlpool v3 implemented from scratch.

It includes:

- Whirlpool S-box
- GF(2^8) multiplication
- generated 64-bit lookup tables
- round constants
- key schedule
- ten cipher rounds
- Whirlpool padding
- Miyaguchi-Preneel compression
- 512-bit hexadecimal digest

No `hashlib` or third-party Whirlpool implementation is used.

### `client.py`

Performs the complete client workflow:

```text
Generate client RSA keys
        ↓
Request server public key
        ↓
Encrypt message using Simplified IDEA
        ↓
Encrypt secret key using server RSA public key
        ↓
Whirlpool(message)
        ↓
Sign Whirlpool digest using client RSA private key
        ↓
Send ciphertext + encrypted key + signature + client public key
```

### `server.py`

Performs the complete server workflow:

```text
Generate server RSA keys
        ↓
Send server public key
        ↓
Receive client data
        ↓
RSA-decrypt secret key
        ↓
Simplified IDEA-decrypt ciphertext
        ↓
Whirlpool(decrypted message)
        ↓
Verify client RSA signature
        ↓
ACCEPTED / REJECTED
```

### `utils.py`

Contains the TCP JSON message helpers and formatted Simplified IDEA trace output.

### `config.py`

Contains:

- host
- port
- student name
- roll number
- assigned algorithm names
- RSA key-generation defaults
- default Simplified IDEA key

## Setup

Python 3.10+ is recommended.

No third-party packages are required.

Optional virtual environment:

```bash
python -m venv .venv
```

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

## IMPORTANT: enter your name

Before submission, replace:

```text
<YOUR FULL NAME>
```

with your actual name in:

- `config.py`
- `client.py`
- `server.py`
- `simplified_idea.py`
- `rsa.py`
- `whirlpool.py`
- `utils.py`
- all test files

Also update:

```python
STUDENT_NAME = "<YOUR FULL NAME>"
```

in `config.py`.

## Run the tests

From the project directory:

```bash
python tests/run_tests.py
```

Expected:

```text
PASS: test_published_vector
PASS: test_key_schedule
PASS: test_message_round_trip
PASS: test_rsa_encrypt_decrypt
PASS: test_rsa_signature
PASS: test_empty
PASS: test_a
PASS: test_abc
ALL TESTS PASSED
```

## Run the server

Terminal 1:

```bash
python server.py
```

The server uses:

```text
Host: 127.0.0.1
Port: 5000
RSA prime size: 384 bits
RSA e: 65537
```

You can override these:

```bash
python server.py --host 127.0.0.1 --port 5000 --bits 384 --e 65537
```

## Run the client

Terminal 2:

```bash
python client.py
```

The client will ask for:

```text
Input Message:
Secret Key (8 hex digits):
```

The default secret key is:

```text
DC6F3F59
```

You can also run non-interactively:

```bash
python client.py --message "Hello Server" --secret-key DC6F3F59
```

## Required message flow

The network protocol is:

### Client → Server

```text
PUBLIC_KEY_REQUEST
```

### Server → Client

```text
SERVER_PUBLIC_KEY
```

### Client → Server

```text
SECURE_MESSAGE
    ├── Ciphertext
    ├── Encrypted Secret Key
    ├── Client Signature
    └── Client Public Key
```

### Server → Client

```text
VERIFICATION_RESULT
    ├── Verification code
    ├── Signature validity
    ├── Hash
    └── Accepted/Rejected
```

## Client-side computations

### 1. Simplified IDEA

```text
Message + Secret Key
        ↓
Simplified IDEA
        ↓
Ciphertext
```

The program prints the intermediate values for all four complete rounds and the final half-round.

### 2. RSA secret-key encryption

```text
Secret Key
    ↓
Server Public RSA Key
    ↓
Encrypted Secret Key
```

### 3. Whirlpool

```text
Message
   ↓
Whirlpool
   ↓
512-bit Digest
```

### 4. Digital signature

```text
Whirlpool Digest
      ↓
Client RSA Private Key
      ↓
Digital Signature
```

## Server-side computations

### 1. RSA secret-key decryption

```text
Encrypted Secret Key
        ↓
Server RSA Private Key
        ↓
Secret Key
```

### 2. Simplified IDEA decryption

```text
Ciphertext + Secret Key
        ↓
Simplified IDEA
        ↓
Decrypted Message
```

### 3. Whirlpool

```text
Decrypted Message
       ↓
Whirlpool
       ↓
Server Hash
```

### 4. Signature verification

```text
Client Signature
      +
Client Public Key
      ↓
Recovered Hash
```

The recovered hash is compared with the Whirlpool hash calculated by the server.

If equal:

```text
Signature: VALID
Message: ACCEPTED
```

Otherwise:

```text
Signature: INVALID
Message: REJECTED
```

## Simplified IDEA details

The implementation treats the 32-bit secret key as eight 4-bit nibbles.

The key schedule generates 28 subkeys by:

1. Splitting the 32-bit key into eight nibbles.
2. Taking the required subkeys.
3. Rotating the complete 32-bit key left by six bits.
4. Splitting again.
5. Repeating until 28 subkeys exist.

Each complete round performs the 14 operations specified by the paper.

The round output is:

```text
Step 11 || Step 13 || Step 12 || Step 14
```

The fifth transformation is the final four-operation half-round.

## Padding

Simplified IDEA operates on 16-bit blocks, so arbitrary UTF-8 messages are padded to an even number of bytes.

The padding is removed after decryption.

## RSA educational note

This project implements textbook RSA because the assignment is about understanding RSA.

It is NOT a production cryptographic implementation.

In particular, production systems should use secure RSA padding schemes such as OAEP/PSS rather than textbook RSA.

The RSA key generation here is intended for the assignment and demonstration.

## Whirlpool verification

The implementation includes standard Whirlpool test vectors for:

- empty input
- `a`
- `abc`

For example:

```text
Whirlpool("abc") =
4E2448A4C6F486BB16B6562C73B4020B
F3043E3A731BCE721AE1B303D97E6D4C
7181EEBDB6C57E277D0E34957114CBD6
C797FC9D95D8B582D225292076D4EEF5
```

## Screenshots required for submission

The assignment requires screenshots of actual execution.

Run the real client and server and capture:

### Client screenshot

It should show:

- Name
- Roll No. 86
- Message
- Secret Key
- Client RSA parameters
- Server public key
- Encrypted Secret Key
- Simplified IDEA intermediate encryption
- Ciphertext
- Whirlpool hash
- Digital Signature

### Server screenshot

It should show:

- Name
- Roll No. 86
- Server RSA parameters
- Encrypted Secret Key
- Decrypted Secret Key
- Simplified IDEA intermediate decryption
- Decrypted Message
- Whirlpool hash
- Verification Code
- Signature: VALID
- Message: ACCEPTED

Do not fabricate screenshots.

Save them as:

```text
screenshots/client_execution.png
screenshots/server_execution.png
```

## Final ZIP

Before submission, remove unnecessary files such as:

```text
__pycache__/
.venv/
.git/
```

Then create:

```text
86_<YOUR_NAME>.zip
```

The ZIP should contain the executable source files, tests, README and the real screenshots required by the assignment.

## Important

This is an educational implementation matching the assignment specification. It should not be used as a replacement for production cryptographic libraries or real secure communication protocols.
