"""
AES-256-GCM File Encryption Handler
====================================
Provides symmetric file encryption using AES-256 in GCM mode
(Galois/Counter Mode) for authenticated encryption.

Features:
  - 256-bit random key generation
  - 96-bit random nonce (IV) per encryption
  - GCM authentication tag for integrity verification
  - File format: [12-byte nonce][16-byte tag][ciphertext]
"""

import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AESHandler:
    """Handles AES-256-GCM encryption and decryption of files."""

    KEY_SIZE = 32  # 256 bits
    NONCE_SIZE = 12  # 96 bits (recommended for GCM)
    TAG_SIZE = 16  # 128-bit authentication tag

    @staticmethod
    def generate_key() -> bytes:
        """
        Generate a cryptographically secure random 256-bit AES key.
        
        Returns:
            bytes: A 32-byte random key.
        """
        return AESGCM.generate_key(bit_length=256)

    @staticmethod
    def save_key(key: bytes, key_path: str) -> None:
        """
        Save the AES key to a file in base64 encoding.
        
        Args:
            key: The 32-byte AES key.
            key_path: Destination file path for the key.
        """
        os.makedirs(os.path.dirname(key_path) or ".", exist_ok=True)
        with open(key_path, "wb") as f:
            f.write(base64.b64encode(key))

    @staticmethod
    def load_key(key_path: str) -> bytes:
        """
        Load an AES key from a base64-encoded key file.
        
        Args:
            key_path: Path to the key file.
            
        Returns:
            bytes: The decoded 32-byte AES key.
            
        Raises:
            FileNotFoundError: If the key file does not exist.
            ValueError: If the key file content is invalid.
        """
        if not os.path.exists(key_path):
            raise FileNotFoundError(f"Key file not found: {key_path}")
        with open(key_path, "rb") as f:
            key_data = f.read()
        key = base64.b64decode(key_data)
        if len(key) != AESHandler.KEY_SIZE:
            raise ValueError(
                f"Invalid key size: expected {AESHandler.KEY_SIZE} bytes, "
                f"got {len(key)} bytes"
            )
        return key

    @staticmethod
    def encrypt_file(input_path: str, output_path: str, key: bytes) -> str:
        """
        Encrypt a file using AES-256-GCM.
        
        The output file format is:
            [12-byte nonce][16-byte GCM tag][ciphertext]
        
        Args:
            input_path: Path to the plaintext file.
            output_path: Path for the encrypted output file.
            key: The 32-byte AES key.
            
        Returns:
            str: The path to the encrypted file.
            
        Raises:
            FileNotFoundError: If the input file does not exist.
        """
        if not os.path.exists(input_path):
            raise FileNotFoundError(f"Input file not found: {input_path}")

        # Read plaintext
        with open(input_path, "rb") as f:
            plaintext = f.read()

        # Generate a random nonce
        nonce = os.urandom(AESHandler.NONCE_SIZE)

        # Encrypt using AES-GCM (returns ciphertext + tag appended)
        aesgcm = AESGCM(key)
        ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, None)

        # Write: nonce + ciphertext_with_tag
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "wb") as f:
            f.write(nonce)
            f.write(ciphertext_with_tag)

        return output_path

    @staticmethod
    def decrypt_file(input_path: str, output_path: str, key: bytes) -> str:
        """
        Decrypt a file that was encrypted with AES-256-GCM.
        
        Expects the input file format:
            [12-byte nonce][16-byte GCM tag][ciphertext]
        
        Args:
            input_path: Path to the encrypted file.
            output_path: Path for the decrypted output file.
            key: The 32-byte AES key.
            
        Returns:
            str: The path to the decrypted file.
            
        Raises:
            FileNotFoundError: If the input file does not exist.
            cryptography.exceptions.InvalidTag: If the file was tampered with
                or the wrong key was used.
        """
        if not os.path.exists(input_path):
            raise FileNotFoundError(f"Encrypted file not found: {input_path}")

        with open(input_path, "rb") as f:
            data = f.read()

        # Extract nonce and ciphertext+tag
        nonce = data[: AESHandler.NONCE_SIZE]
        ciphertext_with_tag = data[AESHandler.NONCE_SIZE :]

        # Decrypt and verify
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, None)

        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "wb") as f:
            f.write(plaintext)

        return output_path
