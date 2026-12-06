"""
sender.py - Encrypt message.txt and write the result to Transmitted_Data.

Run keygen.py first so that receiver_public.pem exists.

Steps:
    1. Read the message from message.txt (UTF-8 text).
    2. Generate a random AES key and a random HMAC key.
    3. Encrypt the message with AES-256-CBC (random IV, PKCS#7 padding).
    4. Encrypt the AES key and HMAC key together with the receiver's
       RSA public key (RSA-OAEP with SHA-256).
    5. Compute an HMAC-SHA256 tag over encrypted_keys + iv + ciphertext
       (encrypt-then-MAC).
    6. Write all four values to Transmitted_Data as JSON, base64-encoded.

Transmitted_Data stands in for the network: the receiver only ever sees this file.
"""

import base64
import json

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import HMAC, SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad

# File names shared with receiver.py and keygen.py.
MESSAGE_FILE = "message.txt"
RECEIVER_PUBLIC_KEY_FILE = "receiver_public.pem"
OUTPUT_FILE = "Transmitted_Data"

# Sizes in bytes.
AES_KEY_SIZE = 32    # 32 bytes = 256 bits, so this is AES-256
HMAC_KEY_SIZE = 32   # 32 bytes, the same size as the SHA-256 output
IV_SIZE = 16         # AES works on 16-byte blocks, so CBC needs a 16-byte IV


def b64(data):
    # Turn raw bytes into a base64 string so they can be stored in JSON.
    # JSON can only hold text, not raw bytes.
    return base64.b64encode(data).decode("ascii")


def main():
    # Step 1: read the message and turn the text into bytes.
    # Encryption works on bytes, not text, so the message is encoded as UTF-8.
    with open(MESSAGE_FILE, "r", encoding="utf-8") as f:
        message = f.read().encode("utf-8")

    # Load the receiver's public key. Anyone may have this key, but only the
    # receiver has the matching private key needed to undo the encryption.
    with open(RECEIVER_PUBLIC_KEY_FILE, "rb") as f:
        receiver_public_key = RSA.import_key(f.read())

    # Step 2: make two new random keys for this message only.
    # One key encrypts (AES), the other authenticates (HMAC). Using separate
    # keys for separate jobs is standard good practice.
    aes_key = get_random_bytes(AES_KEY_SIZE)
    hmac_key = get_random_bytes(HMAC_KEY_SIZE)

    # Step 3: encrypt the message with AES-256 in CBC mode.
    # The IV is random every time, so the same message never encrypts to the same ciphertext.
    # pad() adds PKCS#7 padding so the message length is a multiple of 16 bytes,
    # which CBC mode requires.
    iv = get_random_bytes(IV_SIZE)
    aes_cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    ciphertext = aes_cipher.encrypt(pad(message, AES.block_size))

    # Step 4: encrypt both keys with the receiver's RSA public key.
    # The two keys are joined into one 64-byte value, AES key first, so
    # the receiver can split them back apart: first 32 bytes = AES, last 32 = HMAC.
    # OAEP is the safe padding scheme for RSA encryption. hashAlgo=SHA256 must
    # match on the receiver side (PyCryptodome's default is SHA-1).
    rsa_cipher = PKCS1_OAEP.new(receiver_public_key, hashAlgo=SHA256)
    encrypted_keys = rsa_cipher.encrypt(aes_key + hmac_key)

    # Step 5: compute the MAC (encrypt-then-MAC).
    # The tag covers everything the receiver will use, in this exact order:
    # encrypted_keys, then iv, then ciphertext (raw bytes, not base64).
    # If any of these is changed in transit, the receiver's tag will not match.
    mac = HMAC.new(hmac_key, digestmod=SHA256)
    mac.update(encrypted_keys + iv + ciphertext)
    tag = mac.digest()

    # Step 6: write everything to Transmitted_Data as JSON with base64 values.
    # The field names are the shared format agreed with receiver.py (see README).
    transmitted_data = {
        "encrypted_keys": b64(encrypted_keys),
        "iv": b64(iv),
        "ciphertext": b64(ciphertext),
        "tag": b64(tag),
    }
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(transmitted_data, f, indent=2)

    print(f"Encrypted {MESSAGE_FILE} ({len(message)} bytes) and wrote {OUTPUT_FILE}")


# Only run main() when this file is run directly (python3 sender.py).
if __name__ == "__main__":
    main()
