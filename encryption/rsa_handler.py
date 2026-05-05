"""
Hybrid RSA + AES File Encryption Handler
==========================================
Implements hybrid encryption for files:
  - RSA-2048 (OAEP + SHA-256) for encrypting a per-file AES session key
  - AES-256-GCM for encrypting the actual file data

This avoids RSA's size limitation (can only encrypt ~190 bytes with 2048-bit
key and OAEP padding) by using RSA to wrap a symmetric AES key.

File format for encrypted output:
  [2-byte encrypted_key_length][encrypted_aes_key][12-byte nonce][ciphertext+tag]

Key files:
  - Private key: PEM-encoded RSA private key (password-protected optional)
  - Public key:  PEM-encoded RSA public key
"""

import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class RSAHandler:
    """Handles hybrid RSA+AES encryption and decryption of files."""

    RSA_KEY_SIZE = 2048
    AES_KEY_SIZE = 32  # 256 bits
    NONCE_SIZE = 12  # 96 bits for GCM

    @staticmethod
    def generate_key_pair():
        """
        Generate an RSA-2048 key pair.
        
        Returns:
            tuple: (private_key, public_key) RSA key objects.
        """
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=RSAHandler.RSA_KEY_SIZE,
        )
        public_key = private_key.public_key()
        return private_key, public_key

    @staticmethod
    def save_private_key(private_key, path: str, password: str = None) -> None:
        """
        Save RSA private key in PEM format.
        
        Args:
            private_key: The RSA private key object.
            path: Destination file path.
            password: Optional password to encrypt the private key file.
        """
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        if password:
            encryption = serialization.BestAvailableEncryption(
                password.encode("utf-8")
            )
        else:
            encryption = serialization.NoEncryption()

        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        )
        with open(path, "wb") as f:
            f.write(pem)

    @staticmethod
    def save_public_key(public_key, path: str) -> None:
        """
        Save RSA public key in PEM format.
        
        Args:
            public_key: The RSA public key object.
            path: Destination file path.
        """
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        with open(path, "wb") as f:
            f.write(pem)

    @staticmethod
    def load_private_key(path: str, password: str = None):
        """
        Load an RSA private key from a PEM file.
        
        Args:
            path: Path to the PEM private key file.
            password: Password if the key is encrypted.
            
        Returns:
            The RSA private key object.
        """
        if not os.path.exists(path):
            raise FileNotFoundError(f"Private key not found: {path}")
        with open(path, "rb") as f:
            pem_data = f.read()
        pwd = password.encode("utf-8") if password else None
        return serialization.load_pem_private_key(pem_data, password=pwd)

    @staticmethod
    def load_public_key(path: str):
        """
        Load an RSA public key from a PEM file.
        
        Args:
            path: Path to the PEM public key file.
            
        Returns:
            The RSA public key object.
        """
        if not os.path.exists(path):
            raise FileNotFoundError(f"Public key not found: {path}")
        with open(path, "rb") as f:
            pem_data = f.read()
        return serialization.load_pem_public_key(pem_data)

    @staticmethod
    def encrypt_file(input_path: str, output_path: str, public_key) -> str:
        """
        Encrypt a file using hybrid RSA+AES encryption.
        
        Steps:
            1. Generate a random AES-256 session key
            2. Encrypt the file data with AES-256-GCM
            3. Encrypt the AES key with RSA-OAEP
            4. Write: [key_len (2 bytes)][encrypted_key][nonce][ciphertext+tag]
        
        Args:
            input_path: Path to the plaintext file.
            output_path: Path for the encrypted output file.
            public_key: RSA public key for wrapping the AES key.
            
        Returns:
            str: The path to the encrypted file.
        """
        if not os.path.exists(input_path):
            raise FileNotFoundError(f"Input file not found: {input_path}")

        # Read plaintext
        with open(input_path, "rb") as f:
            plaintext = f.read()

        # Generate random AES session key and nonce
        aes_key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(RSAHandler.NONCE_SIZE)

        # Encrypt file data with AES-GCM
        aesgcm = AESGCM(aes_key)
        ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, None)

        # Encrypt the AES key with RSA public key (OAEP + SHA-256)
        encrypted_aes_key = public_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        # Write encrypted file
        # Format: [2-byte key length][encrypted key][12-byte nonce][ciphertext+tag]
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        key_len = len(encrypted_aes_key)
        with open(output_path, "wb") as f:
            f.write(key_len.to_bytes(2, byteorder="big"))
            f.write(encrypted_aes_key)
            f.write(nonce)
            f.write(ciphertext_with_tag)

        return output_path

    @staticmethod
    def decrypt_file(input_path: str, output_path: str, private_key) -> str:
        """
        Decrypt a file that was encrypted with hybrid RSA+AES encryption.
        
        Steps:
            1. Read the encrypted AES key and ciphertext from file
            2. Decrypt the AES key using RSA private key
            3. Decrypt the file data using the recovered AES key
        
        Args:
            input_path: Path to the encrypted file.
            output_path: Path for the decrypted output file.
            private_key: RSA private key for unwrapping the AES key.
            
        Returns:
            str: The path to the decrypted file.
        """
        if not os.path.exists(input_path):
            raise FileNotFoundError(f"Encrypted file not found: {input_path}")

        with open(input_path, "rb") as f:
            data = f.read()

        # Parse the encrypted file
        key_len = int.from_bytes(data[:2], byteorder="big")
        encrypted_aes_key = data[2 : 2 + key_len]
        nonce = data[2 + key_len : 2 + key_len + RSAHandler.NONCE_SIZE]
        ciphertext_with_tag = data[2 + key_len + RSAHandler.NONCE_SIZE :]

        # Decrypt the AES key with RSA private key
        aes_key = private_key.decrypt(
            encrypted_aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        # Decrypt the file with the recovered AES key
        aesgcm = AESGCM(aes_key)
        plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, None)

        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "wb") as f:
            f.write(plaintext)

        return output_path
