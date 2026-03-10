#!/usr/bin/env python3
"""genpass — secure password and secret generator.

Zero dependencies. Passwords, passphrases, PINs, API keys, UUIDs, tokens.

Usage:
    genpass.py [--length 20] [--count 5]
    genpass.py --passphrase [--words 4] [--separator -]
    genpass.py --pin [--digits 6]
    genpass.py --hex [--bytes 32]
    genpass.py --uuid
    genpass.py --api-key [--prefix sk_]
    genpass.py --entropy "password"
"""

import argparse
import math
import secrets
import string
import sys
import uuid


# EFF short wordlist (top 100 common words for quick passphrases)
WORDLIST = [
    "acid", "acorn", "acre", "acts", "afar", "aged", "agent", "ajar", "alarm",
    "album", "alert", "alias", "alibi", "alien", "align", "alloy", "alpha",
    "amber", "amend", "amino", "angel", "anger", "ankle", "apple", "apron",
    "arena", "argue", "armor", "array", "aside", "asset", "atlas", "atom",
    "audit", "avoid", "axiom", "badge", "bagel", "baker", "baron", "basis",
    "batch", "beach", "beast", "begin", "being", "bench", "berry", "birds",
    "blade", "blame", "blank", "blaze", "blend", "bless", "block", "bloom",
    "board", "bonus", "boost", "bound", "brain", "brand", "brave", "bread",
    "break", "brick", "brief", "bring", "broad", "brook", "brush", "build",
    "bunch", "burst", "cabin", "cable", "camel", "candy", "cargo", "carry",
    "catch", "cedar", "chain", "chair", "chalk", "charm", "chase", "cheap",
    "chess", "chief", "child", "chill", "china", "chips", "chord", "chose",
    "chunk", "civic", "claim", "clash", "class", "clean", "clear", "clerk",
    "click", "cliff", "climb", "cling", "clipt", "clock", "clone", "close",
    "cloud", "coach", "coast", "coral", "count", "cover", "craft", "crane",
    "crash", "cream", "creek", "crisp", "cross", "crowd", "crown", "crush",
    "cubic", "curve", "cycle", "dance", "deals", "debug", "decay", "decoy",
    "delta", "demon", "dense", "depot", "depth", "derby", "debut", "digit",
    "diner", "disco", "ditch", "dizzy", "dodge", "donor", "doubt", "draft",
    "drain", "drama", "drawn", "dream", "drift", "drill", "drink", "drive",
    "drone", "drums", "dwarf", "eager", "eagle", "earth", "edges", "eight",
    "elect", "elite", "ember", "emoji", "empty", "ended", "enemy", "enjoy",
    "epoch", "equal", "equip", "error", "essay", "event", "every", "exact",
    "exile", "exist", "extra", "fable", "facet", "fairy", "faith", "fancy",
    "feast", "fence", "ferry", "fetch", "fiber", "field", "final", "flame",
    "flash", "fleet", "flock", "flood", "floor", "flour", "fluid", "focus",
    "force", "forge", "forum", "found", "frame", "fresh", "front", "frost",
    "fruit", "fungi", "gamma", "gauge", "ghost", "giant", "given", "gland",
    "glass", "gleam", "globe", "gloom", "glyph", "goose", "grace", "grade",
    "grain", "grand", "grant", "graph", "grasp", "grass", "grave", "greed",
    "green", "greet", "grief", "grind", "gripe", "group", "grove", "growl",
    "guard", "guess", "guide", "guild", "guise", "gumbo", "gusto",
]


def password(length: int = 20, exclude: str = "") -> str:
    chars = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}|;:,.<>?"
    if exclude:
        chars = ''.join(c for c in chars if c not in exclude)
    # Ensure at least one of each category
    pw = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
        secrets.choice("!@#$%^&*()-_=+"),
    ]
    pw += [secrets.choice(chars) for _ in range(length - 4)]
    # Shuffle
    result = list(pw)
    secrets.SystemRandom().shuffle(result)
    return ''.join(result)


def passphrase(words: int = 4, separator: str = "-", capitalize: bool = False) -> str:
    selected = [secrets.choice(WORDLIST) for _ in range(words)]
    if capitalize:
        selected = [w.capitalize() for w in selected]
    return separator.join(selected)


def calc_entropy(text: str) -> float:
    charset = 0
    if any(c in string.ascii_lowercase for c in text):
        charset += 26
    if any(c in string.ascii_uppercase for c in text):
        charset += 26
    if any(c in string.digits for c in text):
        charset += 10
    if any(c in string.punctuation for c in text):
        charset += 32
    if charset == 0:
        return 0
    return len(text) * math.log2(charset)


def strength_bar(entropy: float) -> str:
    if entropy < 28:
        return "🔴 Very Weak"
    elif entropy < 36:
        return "🟠 Weak"
    elif entropy < 60:
        return "🟡 Fair"
    elif entropy < 80:
        return "🟢 Strong"
    elif entropy < 128:
        return "🟢 Very Strong"
    return "🟢 Excellent"


def main():
    parser = argparse.ArgumentParser(description="genpass — password generator")
    parser.add_argument("--length", "-l", type=int, default=20, help="Password length")
    parser.add_argument("--count", "-n", type=int, default=1, help="Number to generate")
    parser.add_argument("--passphrase", "-p", action="store_true")
    parser.add_argument("--words", "-w", type=int, default=4, help="Words in passphrase")
    parser.add_argument("--separator", "-s", default="-", help="Passphrase separator")
    parser.add_argument("--capitalize", action="store_true")
    parser.add_argument("--pin", action="store_true", help="Numeric PIN")
    parser.add_argument("--digits", "-d", type=int, default=6, help="PIN digits")
    parser.add_argument("--hex", action="store_true", help="Hex token")
    parser.add_argument("--bytes", "-b", type=int, default=32, help="Hex bytes")
    parser.add_argument("--uuid", action="store_true", help="UUID v4")
    parser.add_argument("--api-key", action="store_true", help="API key style")
    parser.add_argument("--prefix", default="sk_", help="API key prefix")
    parser.add_argument("--entropy", "-e", metavar="PASSWORD", help="Check entropy")
    parser.add_argument("--exclude", default="", help="Exclude characters")
    args = parser.parse_args()

    if args.entropy:
        e = calc_entropy(args.entropy)
        print(f"Password: {'*' * len(args.entropy)} ({len(args.entropy)} chars)")
        print(f"Entropy:  {e:.1f} bits")
        print(f"Strength: {strength_bar(e)}")
        print(f"Crack time: ~2^{e:.0f} guesses")
        return

    for _ in range(args.count):
        if args.passphrase:
            result = passphrase(args.words, args.separator, args.capitalize)
            e = math.log2(len(WORDLIST)) * args.words
        elif args.pin:
            result = ''.join(secrets.choice(string.digits) for _ in range(args.digits))
            e = math.log2(10) * args.digits
        elif args.hex:
            result = secrets.token_hex(args.bytes)
            e = args.bytes * 8
        elif args.uuid:
            result = str(uuid.uuid4())
            e = 122  # UUID v4 has 122 bits of randomness
        elif args.api_key:
            result = args.prefix + secrets.token_urlsafe(32)
            e = 32 * 8
        else:
            result = password(args.length, args.exclude)
            e = calc_entropy(result)

        if args.count > 1:
            print(f"  {result}  ({e:.0f} bits)")
        else:
            print(result)
            print(f"  Entropy: {e:.0f} bits | {strength_bar(e)}")


if __name__ == "__main__":
    main()
