# genpass

Secure password and secret generator. Zero dependencies.

## Usage

```bash
python3 genpass.py                        # 20-char password
python3 genpass.py -l 32 -n 5            # 5 passwords, 32 chars
python3 genpass.py --passphrase -w 5     # 5-word passphrase
python3 genpass.py --pin --digits 8      # 8-digit PIN
python3 genpass.py --hex --bytes 64      # 64-byte hex token
python3 genpass.py --uuid                # UUID v4
python3 genpass.py --api-key --prefix sk_  # API key
python3 genpass.py --entropy "mypass123" # Check password strength
```

## Features

- **Passwords** with guaranteed mixed case + digits + symbols
- **Passphrases** from 300+ word list
- **PINs**, **hex tokens**, **UUIDs**, **API keys**
- **Entropy calculation** and strength rating
- Uses `secrets` module (cryptographically secure)

## Philosophy

One file. Zero deps. Does one thing well.
