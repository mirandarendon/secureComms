"""
keygen.py - Generate the RSA key pairs for the sender and the receiver.

Run this once before running sender.py and receiver.py.

It creates four files in the current folder:
    sender_private.pem      sender_public.pem
    receiver_private.pem    receiver_public.pem

In a real system each party would generate its own key pair on its own
machine and only share the public key. Here both parties live in one
folder, so one script makes both pairs to keep setup simple.

The .pem files are listed in .gitignore so private keys are never committed.
"""

from Crypto.PublicKey import RSA

# RSA key size in bits. 2048 bits is the common minimum considered secure.
KEY_SIZE = 2048


def generate_key_pair(name):
    # Generate one RSA key pair and save it as <name>_private.pem and <name>_public.pem
    # Create a new random RSA key. This object holds both the private and the public parts of the key.
    key = RSA.generate(KEY_SIZE)

    # Save the private key. This must stay secret with its owner.
    # export_key() returns the key in PEM format as bytes, so the file is opened in "wb" mode.
    private_file = f"{name}_private.pem"
    with open(private_file, "wb") as f:
        f.write(key.export_key())

    # Save the public key. This is the part that is shared with the other party.
    public_file = f"{name}_public.pem"
    with open(public_file, "wb") as f:
        f.write(key.publickey().export_key())

    print(f"Created {private_file} and {public_file}")


def main():
    # One key pair for each party.
    generate_key_pair("sender")
    generate_key_pair("receiver")


# Only run main() when this file is run directly (python3 keygen.py),
# not when it is imported by another file.
if __name__ == "__main__":
    main()
