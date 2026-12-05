# CS 4600 Final Project: Secure Communication System
 
**Authors:** Miranda Rendon, Hope Gomez
 
A sender and receiver program that exchange an encrypted, authenticated message, written in Python with PyCryptodome. Local files simulate the network.
 
## Design
 
- RSA-2048 key pairs for sender and receiver
- AES-256-CBC for message encryption (random IV, PKCS#7 padding)
- RSA-OAEP (SHA-256) to encrypt the AES and HMAC keys
- HMAC-SHA256 over the encrypted keys, IV and ciphertext (encrypt-then-MAC)
 
## Files
 
| File | Purpose |
|---|---|
| `keygen.py` | Generates both RSA key pairs |
| `sender.py` | Encrypts `message.txt` and writes `Transmitted_Data` |
| `receiver.py` | Verifies and decrypts `Transmitted_Data` |
| `requirements.txt` | Lists `pycryptodome` |
 
## Requirements
 
- Python 3
- PyCryptodome
 
## Setup
 
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```
 
On Windows, activate with `.venv\Scripts\activate` and use `python` instead of `python3`.
 
## Usage
 
1. Generate the keys: `python3 keygen.py`
2. Write your message in `message.txt`
3. Run the sender: `python3 sender.py`
4. Run the receiver: `python3 receiver.py`
 
The receiver prints the original message if authentication succeeds, and stops with an error if it fails.
 
## Transmitted_Data Format
 
Encoding: JSON, with each value in base64.
 
Contents:
 
- Encrypted AES and HMAC keys
- IV
- Ciphertext
- HMAC tag
 
The HMAC input is the encrypted keys, then the IV, then the ciphertext.
 