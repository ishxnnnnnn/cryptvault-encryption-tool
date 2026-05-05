# 🔐 CryptVault — AES / RSA File Encryption Tool

A Python-based GUI tool for secure file encryption using **AES-256-GCM** (symmetric) and **RSA-2048 + AES hybrid** (asymmetric) encryption.

## Features

| Feature | Details |
|---|---|
| **AES-256-GCM** | Authenticated symmetric encryption with integrity protection |
| **RSA-2048 Hybrid** | Asymmetric key wrapping (RSA-OAEP) + AES-256-GCM data encryption |
| **Key Management** | Generate, save, and load encryption keys via GUI |
| **Tkinter GUI** | Modern dark-themed desktop interface |
| **Threaded** | Non-blocking encryption for large files |

## Project Structure

```
info sec project/
├── main.py                  # GUI entry point
├── encryption/
│   ├── __init__.py
│   ├── aes_handler.py       # AES-256-GCM logic
│   └── rsa_handler.py       # Hybrid RSA+AES logic
├── keys/                    # Generated keys stored here
├── output/                  # Encrypted/decrypted files output here
├── requirements.txt
└── README.md
```

## Setup

```bash
pip install -r requirements.txt
```

## Usage

```bash
python main.py
```

### Pipeline

1. **Select File** — Browse to choose any file
2. **Choose Encryption Type** — AES (symmetric) or RSA (asymmetric hybrid)
3. **Generate Key** — Click "Generate New Key" or load an existing one
4. **Encrypt** — Click "Encrypt File" → output saved to `output/`
5. **Decrypt** — Select the `.enc` file + key → Click "Decrypt File"

## Encryption Details

### AES-256-GCM
- 256-bit random key
- 96-bit random nonce per file
- GCM authentication tag for tamper detection
- File format: `[nonce][ciphertext+tag]`

### RSA-2048 Hybrid
- RSA-2048 with OAEP padding (SHA-256) wraps a per-file AES-256 session key
- File data encrypted with AES-256-GCM
- File format: `[key_len][encrypted_aes_key][nonce][ciphertext+tag]`

## Requirements

- Python 3.8+
- `cryptography` library
