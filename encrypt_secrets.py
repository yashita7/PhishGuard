#!/usr/bin/env python3
"""
PhishGuard M3 - Secrets Encryption CLI
Interactive CLI tool to encrypt API keys and secrets
"""

import os
import sys
import getpass
import secrets
from typing import Dict, Any
from crypto_simple import save_encrypted


def generate_signing_secret() -> str:
    """
    Generate a cryptographically secure signing secret.
    
    Returns:
        64-character hex string (256 bits)
    """
    return secrets.token_hex(32)


def prompt_passphrase() -> str:
    """
    Prompt user for passphrase with confirmation.
    
    Returns:
        Validated passphrase
        
    Raises:
        SystemExit: If passphrases don't match or user cancels
    """
    print("\n🔐 PhishGuard Secrets Encryption")
    print("=" * 50)
    print("\nYou will create a master passphrase to encrypt your secrets.")
    print("⚠️  IMPORTANT: Store this passphrase securely!")
    print("    Without it, you cannot decrypt your secrets.\n")
    
    while True:
        passphrase = getpass.getpass("Enter master passphrase: ")
        
        if not passphrase:
            print("❌ Passphrase cannot be empty. Try again.\n")
            continue
        
        if len(passphrase) < 8:
            print("⚠️  Warning: Passphrase is short. Recommend 12+ characters.\n")
        
        confirm = getpass.getpass("Confirm passphrase: ")
        
        if passphrase == confirm:
            print("✅ Passphrase confirmed.\n")
            return passphrase
        else:
            print("❌ Passphrases do not match. Try again.\n")


def prompt_secrets() -> Dict[str, Any]:
    """
    Interactively prompt user for all secrets.
    
    Returns:
        Dictionary containing all secrets
    """
    print("📝 Enter your API keys and credentials")
    print("=" * 50)
    print("(Press Enter to skip optional fields)\n")
    
    secrets_data = {}
    
    # Gemini API Key
    gemini_key = getpass.getpass("Gemini API Key: ").strip()
    if gemini_key:
        secrets_data['gemini_api_key'] = gemini_key
    
    # MongoDB URI
    mongo_uri = getpass.getpass("MongoDB URI (optional): ").strip()
    if mongo_uri:
        secrets_data['mongo_uri'] = mongo_uri
    
    # Twilio SID
    twilio_sid = getpass.getpass("Twilio Account SID (optional): ").strip()
    if twilio_sid:
        secrets_data['twilio_sid'] = twilio_sid
    
    # Twilio Auth Token
    twilio_token = getpass.getpass("Twilio Auth Token (optional): ").strip()
    if twilio_token:
        secrets_data['twilio_token'] = twilio_token
    
    # Generate signing secret automatically
    print("\n🔑 Generating signing secret...")
    secrets_data['signing_secret'] = generate_signing_secret()
    print("✅ Signing secret generated (256-bit)")
    
    return secrets_data


def main():
    """
    Main CLI workflow for encrypting secrets.
    """
    try:
        # Check if secrets.enc already exists
        output_file = "secrets.enc"
        if os.path.exists(output_file):
            print(f"\n⚠️  Warning: {output_file} already exists!")
            response = input("Overwrite? (yes/no): ").strip().lower()
            if response not in ['yes', 'y']:
                print("❌ Operation cancelled.")
                sys.exit(0)
            print()
        
        # Step 1: Get passphrase
        passphrase = prompt_passphrase()
        
        # Step 2: Collect secrets
        secrets_data = prompt_secrets()
        
        if not secrets_data:
            print("\n❌ No secrets provided. Exiting.")
            sys.exit(1)
        
        # Step 3: Encrypt and save
        print(f"\n🔒 Encrypting secrets to {output_file}...")
        try:
            save_encrypted(secrets_data, output_file, passphrase)
            print(f"✅ Secrets encrypted successfully!")
        except Exception as e:
            print(f"❌ Encryption failed: {e}")
            sys.exit(1)
        
        # Step 4: Display summary
        print("\n" + "=" * 50)
        print("📦 Encrypted Secrets Summary")
        print("=" * 50)
        
        secret_keys = list(secrets_data.keys())
        for key in secret_keys:
            if key == 'signing_secret':
                print(f"  ✓ {key} (auto-generated)")
            else:
                print(f"  ✓ {key}")
        
        print(f"\n📁 File: {output_file}")
        print(f"🔐 Encryption: AES-256-GCM with scrypt key derivation")
        
        # Step 5: Usage instructions
        print("\n" + "=" * 50)
        print("📖 How to Load Secrets")
        print("=" * 50)
        print("\n1️⃣  In Python code:")
        print("   from crypto_simple import load_encrypted")
        print(f"   secrets = load_encrypted('{output_file}', passphrase)")
        print("   api_key = secrets['gemini_api_key']")
        
        print("\n2️⃣  In Streamlit app:")
        print("   - Go to the '🔐 Security' tab")
        print("   - Click 'Load Secrets'")
        print("   - Enter your passphrase")
        print("   - Secrets will be loaded into session state")
        
        print("\n3️⃣  Security reminders:")
        print("   ⚠️  Never commit secrets.enc to git (already in .gitignore)")
        print("   ⚠️  Store your passphrase securely (password manager)")
        print("   ⚠️  Backup secrets.enc in a secure location")
        
        print("\n✅ Setup complete!\n")
        
    except KeyboardInterrupt:
        print("\n\n❌ Operation cancelled by user.")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Unexpected error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
