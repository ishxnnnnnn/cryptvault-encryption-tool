"""
CryptVault — Command-Line Demo
================================
Demonstrates both AES-256-GCM and Hybrid RSA+AES encryption/decryption
end-to-end, with full console output showing each step.
"""

import os, sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from encryption.aes_handler import AESHandler
from encryption.rsa_handler import RSAHandler

KEYS_DIR = os.path.join(BASE_DIR, "keys")
OUTPUT_DIR = os.path.join(BASE_DIR, "output")
SAMPLE = os.path.join(BASE_DIR, "sample_test.txt")

os.makedirs(KEYS_DIR, exist_ok=True)
os.makedirs(OUTPUT_DIR, exist_ok=True)

DIVIDER = "=" * 60

def show_file(label, path, binary=False):
    size = os.path.getsize(path)
    print(f"  📄 {label}: {os.path.basename(path)}  ({size} bytes)")
    if binary:
        with open(path, "rb") as f:
            raw = f.read(60)
        print(f"     hex: {raw.hex()[:80]}{'...' if size > 60 else ''}")
    else:
        with open(path, "r") as f:
            print(f"     content: {f.read().strip()}")


print(f"\n{DIVIDER}")
print("  🔐  CryptVault — Encryption Demo")
print(DIVIDER)

# ── Original File ─────────────────────────────────────────────
print("\n── Original File ──")
show_file("Input", SAMPLE)

# ══════════════════════════════════════════════════════════════
# PART 1 — AES-256-GCM (Symmetric Encryption)
# ══════════════════════════════════════════════════════════════
print(f"\n{DIVIDER}")
print("  PART 1 ▸ AES-256-GCM  (Symmetric Encryption)")
print(DIVIDER)

# 1a. Generate key
print("\n[1] Generating AES-256 key...")
aes_key = AESHandler.generate_key()
aes_key_path = os.path.join(KEYS_DIR, "aes_key.key")
AESHandler.save_key(aes_key, aes_key_path)
print(f"  ✅ Key saved → {aes_key_path}")
print(f"     key (hex): {aes_key.hex()}")

# 1b. Encrypt
print("\n[2] Encrypting file with AES-256-GCM...")
aes_enc = os.path.join(OUTPUT_DIR, "sample_test.txt.aes.enc")
AESHandler.encrypt_file(SAMPLE, aes_enc, aes_key)
show_file("Encrypted", aes_enc, binary=True)
print("  ✅ File encrypted — ciphertext is unreadable binary!")

# 1c. Decrypt
print("\n[3] Decrypting file with same AES key...")
aes_dec = os.path.join(OUTPUT_DIR, "decrypted_sample_test_aes.txt")
AESHandler.decrypt_file(aes_enc, aes_dec, aes_key)
show_file("Decrypted", aes_dec)
print("  ✅ Decryption successful — original content recovered!")


# ══════════════════════════════════════════════════════════════
# PART 2 — RSA-2048 + AES Hybrid (Asymmetric Encryption)
# ══════════════════════════════════════════════════════════════
print(f"\n{DIVIDER}")
print("  PART 2 ▸ RSA-2048 + AES Hybrid  (Asymmetric Encryption)")
print(DIVIDER)

# 2a. Generate RSA key pair
print("\n[1] Generating RSA-2048 key pair...")
priv_key, pub_key = RSAHandler.generate_key_pair()
priv_path = os.path.join(KEYS_DIR, "rsa_private.pem")
pub_path  = os.path.join(KEYS_DIR, "rsa_public.pem")
RSAHandler.save_private_key(priv_key, priv_path)
RSAHandler.save_public_key(pub_key, pub_path)
print(f"  ✅ Private key → {priv_path}")
print(f"  ✅ Public key  → {pub_path}")

# 2b. Encrypt with public key
print("\n[2] Encrypting file with RSA+AES hybrid (public key)...")
rsa_enc = os.path.join(OUTPUT_DIR, "sample_test.txt.rsa.enc")
RSAHandler.encrypt_file(SAMPLE, rsa_enc, pub_key)
show_file("Encrypted", rsa_enc, binary=True)
print("  ✅ File encrypted with public key!")

# 2c. Decrypt with private key
print("\n[3] Decrypting file with RSA private key...")
rsa_dec = os.path.join(OUTPUT_DIR, "decrypted_sample_test_rsa.txt")
RSAHandler.decrypt_file(rsa_enc, rsa_dec, priv_key)
show_file("Decrypted", rsa_dec)
print("  ✅ Decryption successful — original content recovered!")


# ══════════════════════════════════════════════════════════════
# Summary
# ══════════════════════════════════════════════════════════════
print(f"\n{DIVIDER}")
print("  📊  Summary")
print(DIVIDER)
print("""
  ┌──────────────────┬─────────────────────────────────────┐
  │  Algorithm       │  Details                            │
  ├──────────────────┼─────────────────────────────────────┤
  │  AES-256-GCM     │  Symmetric, 256-bit key, 96-bit IV │
  │                  │  GCM auth tag for tamper detection  │
  ├──────────────────┼─────────────────────────────────────┤
  │  RSA-2048 Hybrid │  RSA-OAEP wraps AES-256 session key│
  │                  │  Data encrypted with AES-256-GCM   │
  └──────────────────┴─────────────────────────────────────┘

  Generated Files:
""")

for dirpath, label in [(KEYS_DIR, "🔑 Keys"), (OUTPUT_DIR, "📦 Output")]:
    print(f"  {label}:")
    for fname in sorted(os.listdir(dirpath)):
        fpath = os.path.join(dirpath, fname)
        print(f"    • {fname}  ({os.path.getsize(fpath)} bytes)")
    print()

print(DIVIDER)
print("  ✅ Demo complete!")
print(DIVIDER + "\n")
