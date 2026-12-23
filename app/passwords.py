"""Password policy, strength estimate and secure generator. No network or breach-database lookups."""

import math
import re
import secrets
import string

MIN_LENGTH, MAX_LENGTH = 12, 128
COMMON = {
    "password", "passw0rd", "123456", "12345678", "123456789", "1234567890", "qwerty", "qwertyuiop",
    "letmein", "welcome", "admin", "administrator", "iloveyou", "monkey", "dragon", "football",
    "baseball", "abc123", "111111", "000000", "sunshine", "princess", "login", "master", "shadow",
    "superman", "trustno1", "changeme", "secret", "default", "passw0rd1", "welcome1", "p@ssw0rd",
    "qazwsx", "zaq12wsx", "1q2w3e4r", "1qaz2wsx", "michael", "charlie", "freedom", "whatever",
    "hello", "hunter2", "starwars", "computer", "internet", "ninja", "mustang", "access", "flower",
}
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
AMBIGUOUS = set("Il1O0o")


def _is_common(password: str) -> bool:
    lowered = password.lower()
    for candidate in (lowered, lowered.translate(_LEET)):
        stripped = re.sub(r"[\d\W_]+$", "", candidate)
        if candidate in COMMON or stripped in COMMON:
            return True
    return False


def _has_sequence(password: str, run: int = 5) -> bool:
    lowered = password.lower()
    count, direction = 1, 0
    for a, b in zip(lowered, lowered[1:]):
        step = ord(b) - ord(a)
        if step in (1, -1) and (direction in (0, step)):
            count, direction = count + 1, step
        else:
            count, direction = 1, step if step in (1, -1) else 0
        if count >= run:
            return True
    return False


def estimate_bits(password: str) -> float:
    """Rough entropy estimate (an upper bound; patterns reduce real strength)."""
    pool = sum(size for size, test in [(26, str.islower), (26, str.isupper), (10, str.isdigit)]
               if any(test(c) for c in password))
    pool += 33 if any(not c.isalnum() for c in password) else 0
    pool = max(pool, 2)
    unique_ratio = len(set(password)) / max(len(password), 1)
    return len(password) * math.log2(pool) * min(1.0, 0.4 + unique_ratio)


def check_password(password: object, username: str | None = None) -> dict:
    """Return {'ok', 'score' (0-4), 'bits', 'issues'}. Never raises."""
    if not isinstance(password, str):
        return {"ok": False, "score": 0, "bits": 0.0, "issues": ["Password must be text."]}
    issues = []
    if len(password) < MIN_LENGTH:
        issues.append(f"Use at least {MIN_LENGTH} characters.")
    if len(password) > MAX_LENGTH:
        issues.append(f"Use at most {MAX_LENGTH} characters.")
    if _is_common(password):
        issues.append("This is a very common password.")
    if len(set(password)) < 5 and password:
        issues.append("Use more different characters.")
    if _has_sequence(password):
        issues.append("Avoid long sequences such as 12345 or abcde.")
    if username and len(username) >= 3 and username.lower() in password.lower():
        issues.append("Do not include your username.")
    bits = estimate_bits(password)
    score = 0 if bits < 28 else 1 if bits < 40 else 2 if bits < 60 else 3 if bits < 80 else 4
    if issues:
        score = min(score, 1)
    return {"ok": not issues, "score": score, "bits": round(bits, 1), "issues": issues}


def generate_password(length: int = 20, lower=True, upper=True, digits=True, symbols=True,
                      avoid_ambiguous: bool = False) -> str:
    """Generate a random password with the `secrets` module, using at least one of each chosen class."""
    if not isinstance(length, int) or not MIN_LENGTH <= length <= MAX_LENGTH:
        raise ValueError(f"Length must be between {MIN_LENGTH} and {MAX_LENGTH}.")
    classes = [chars for chars, on in [(string.ascii_lowercase, lower), (string.ascii_uppercase, upper),
                                       (string.digits, digits), ("!@#$%^&*()-_=+[]{}:,.?", symbols)] if on]
    if not classes:
        raise ValueError("Choose at least one character type.")
    if avoid_ambiguous:
        classes = ["".join(c for c in chars if c not in AMBIGUOUS) for chars in classes]
    chosen = [secrets.choice(chars) for chars in classes]
    pool = "".join(classes)
    chosen += [secrets.choice(pool) for _ in range(length - len(chosen))]
    secrets.SystemRandom().shuffle(chosen)
    return "".join(chosen)
