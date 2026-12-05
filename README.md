# CS 4600 Final Project: Secure Communication System
 
**Authors:** Miranda Rendon, Hope Gomez
 
A sender and receiver program that exchange an encrypted, authenticated message, written in [Language] with [Crypto Library]. Local files simulate the network.
 
## Design
 
- RSA-2048 key pairs for sender and receiver
- AES-256-CBC for message encryption (random IV)
- RSA-OAEP (SHA-256) to encrypt the AES and HMAC keys
- HMAC-SHA256 over the encrypted keys, IV and ciphertext (encrypt-then-MAC)
 
## Files
 
| File | Purpose |
|---|---|
| `keygen.[ext]` | Generates both RSA key pairs |
| `sender.[ext]` | Encrypts `message.txt` and writes `Transmitted_Data` |
| `receiver.[ext]` | Verifies and decrypts `Transmitted_Data` |
 
## Requirements
 
- [Language and version]
- [Crypto library and version]
 
## Setup
 
```bash
[Install or build command]
```
 
## Usage
 
1. Generate the keys: `[keygen command]`
2. Write your message in `message.txt`
3. Run the sender: `[sender command]`
4. Run the receiver: `[receiver command]`
 
The receiver prints the original message if authentication succeeds, and stops with an error if it fails.
 
## Transmitted_Data Format
 
Encoding: [Binary or JSON]
 
Contents:
 
- Encrypted AES and HMAC keys
- IV
- Ciphertext
- HMAC tag
 
The HMAC input is the encrypted keys, then the IV, then the ciphertext.
 