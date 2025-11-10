#!/usr/bin/env python3
"""
Quick script to update MONGO_URI in secrets.enc for local MongoDB
"""

from crypto_simple import load_encrypted, save_encrypted

def main():
    print("🔐 MongoDB URI Update Script")
    print("=" * 50)
    print()
    
    # Get passphrase
    passphrase = input("Enter your secrets passphrase: ")
    
    try:
        # Load existing secrets
        print("\n🔓 Decrypting secrets...")
        secrets = load_encrypted('secrets.enc', passphrase)
        
        # Show current URI (masked)
        current_uri = secrets.get('MONGO_URI', 'Not set')
        if 'mongodb' in current_uri:
            # Mask credentials if present
            if '@' in current_uri:
                masked = current_uri.split('@')[0][:20] + '...' + current_uri.split('@')[1]
            else:
                masked = current_uri
            print(f"Current MONGO_URI: {masked}")
        else:
            print(f"Current MONGO_URI: {current_uri}")
        
        print("\n📝 Choose an option:")
        print("  1. Use local MongoDB (mongodb://localhost:27017)")
        print("  2. Enter custom MongoDB URI")
        print("  3. Cancel (keep current)")
        
        choice = input("\nYour choice (1-3): ").strip()
        
        if choice == "1":
            new_uri = "mongodb://localhost:27017"
            print(f"\n✅ Setting URI to: {new_uri}")
        elif choice == "2":
            new_uri = input("\nEnter MongoDB URI: ").strip()
            if not new_uri.startswith('mongodb://') and not new_uri.startswith('mongodb+srv://'):
                print("❌ Invalid URI format. Must start with 'mongodb://' or 'mongodb+srv://'")
                return
        elif choice == "3":
            print("\n✅ No changes made")
            return
        else:
            print("\n❌ Invalid choice")
            return
        
        # Update and save
        secrets['MONGO_URI'] = new_uri
        
        print("\n💾 Saving encrypted secrets...")
        save_encrypted(secrets, 'secrets.enc', passphrase)
        
        print("\n✅ SUCCESS! MongoDB URI updated")
        print("\n📋 Next steps:")
        print("  1. Run: streamlit run app.py")
        print("  2. Go to Security tab")
        print("  3. Load secrets")
        print("  4. Verify connection in logs")
        
    except ValueError as e:
        print(f"\n❌ Decryption failed: {e}")
        print("💡 Check your passphrase and try again")
    except FileNotFoundError:
        print("\n❌ secrets.enc not found")
        print("💡 Run 'python encrypt_secrets.py' to create it")
    except Exception as e:
        print(f"\n❌ Error: {e}")

if __name__ == "__main__":
    main()
