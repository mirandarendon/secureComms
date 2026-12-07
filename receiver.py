"""
receiver.py - Read, authenticate, and decrypt Transmitted_Data.

Run keygen.py and sender.py first. keygen.py creates the receiver's private
key, and sender.py writes Transmitted_Data.

Steps:
    1. Read the four base64-encoded values from Transmitted_Data.
    2. Load the receiver's RSA private key.
    3. Decrypt the AES and HMAC keys with RSA-OAEP (SHA-256).
    4. Verify the HMAC-SHA256 tag over encrypted_keys + iv + ciphertext.
       Verification happens before AES decryption (encrypt-then-MAC).
    5. Decrypt the ciphertext with AES-256-CBC.
    6. Remove PKCS#7 padding and print the original UTF-8 message.

Transmitted_Data stands in for the network: the receiver authenticates and
decrypts only the values contained in that file.
"""

import base64
import json

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import HMAC, SHA256
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import unpad

# File names shared with sender.py and keygen.py.
RECEIVER_PRIVATE_KEY_FILE = "receiver_private.pem"
INPUT_FILE = "Transmitted_Data"

# Sizes in bytes.
AES_KEY_SIZE = 32    # 32 bytes = 256 bits, so this is AES-256
HMAC_KEY_SIZE = 32   # 32 bytes, the same size as the SHA-256 output
IV_SIZE = 16         # AES works on 16-byte blocks, so CBC needs a 16-byte IV


def b64decode(value):
    # Turn a base64 string from the JSON file back into raw bytes.
    return base64.b64decode(value)


def main():
    # Step 1: read Transmitted_Data and decode each field from base64.
    with open(INPUT_FILE, "r", encoding="utf-8") as f:
        transmitted_data = json.load(f)

    encrypted_keys = b64decode(transmitted_data["encrypted_keys"])
    iv = b64decode(transmitted_data["iv"])
    ciphertext = b64decode(transmitted_data["ciphertext"])
    tag = b64decode(transmitted_data["tag"])

    # Step 2: load the receiver's private key. This key must stay secret and
    # is the only key that can decrypt the AES and HMAC keys.
    with open(RECEIVER_PRIVATE_KEY_FILE, "rb") as f:
        receiver_private_key = RSA.import_key(f.read())

    # Step 3: decrypt both session keys using RSA-OAEP.
    # The sender used SHA-256 for OAEP, so the receiver must use the same
    # hash algorithm.
    rsa_cipher = PKCS1_OAEP.new(receiver_private_key, hashAlgo=SHA256)
    decrypted_keys = rsa_cipher.decrypt(encrypted_keys)

    # The two keys are joined by the sender in this order:
    # first 32 bytes = AES key, last 32 bytes = HMAC key.
    if len(decrypted_keys) != AES_KEY_SIZE + HMAC_KEY_SIZE:
        raise ValueError("Decrypted key data has an unexpected length")
    aes_key = decrypted_keys[:AES_KEY_SIZE]
    hmac_key = decrypted_keys[AES_KEY_SIZE:]

    # Step 4: verify the MAC before decrypting the message.
    # If encrypted_keys, the IV, or the ciphertext was changed in transit,
    # the recomputed tag will not match the supplied tag.
    mac = HMAC.new(hmac_key, digestmod=SHA256)
    mac.update(encrypted_keys + iv + ciphertext)
    expected_tag = mac.digest()

    if not HMAC.compare_digest(tag, expected_tag):
        raise ValueError("Authentication failed: the transmitted data was changed")

    # Step 5: decrypt the ciphertext with AES-256-CBC.
    if len(iv) != IV_SIZE:
        raise ValueError("IV has an unexpected length")

    aes_cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    padded_message = aes_cipher.decrypt(ciphertext)

    # Step 6: remove PKCS#7 padding and convert the UTF-8 bytes to text.
    message = unpad(padded_message, AES.block_size).decode("utf-8")
    print(message)


# Only run main() when this file is run directly (python3 receiver.py).
if __name__ == "__main__":
    main()
