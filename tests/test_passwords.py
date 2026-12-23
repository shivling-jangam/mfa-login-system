import string

import pytest

from app.passwords import MAX_LENGTH, MIN_LENGTH, check_password, generate_password


@pytest.mark.parametrize("password", ["correct horse battery staple", "aB3$kL9#mQ2!xZ", "x7Kp2vQm9RtL4wZs"])
def test_acceptable_passwords(password):
    assert check_password(password)["ok"] is True


@pytest.mark.parametrize("password, fragment", [
    ("short1A!", "at least"), ("password1234", "common"), ("Passw0rd!!!!!", "common"),
    ("PASSWORD", "common"), ("aaaaaaaaaaaaaaaa", "different characters"), ("abcdefghijklmnop", "sequences"),
    ("x1234567890Zq", "sequences"), ("A" * 129 + "b1", "at most"),
])
def test_rejected_passwords(password, fragment):
    result = check_password(password)
    assert not result["ok"] and any(fragment in issue for issue in result["issues"]) and result["score"] <= 1


def test_username_in_password_and_bad_types():
    assert not check_password("shivling-Rock-77x!", "Shivling")["ok"]
    assert check_password("shivling-Rock-77x!")["ok"]
    for bad in (None, 5, b"x", ["a"]):
        assert check_password(bad)["ok"] is False


def test_score_increases_with_length_and_variety():
    assert check_password("abcdefghijkl")["score"] <= 1
    assert check_password("Zq7#mL2$vN8!pXw4Rt9&")["score"] == 4


def test_generator_policy_and_randomness():
    first = generate_password(20)
    assert len(first) == 20 and check_password(first)["ok"]
    assert first != generate_password(20)
    for _ in range(50):
        pw = generate_password(MIN_LENGTH)
        assert any(c in string.ascii_lowercase for c in pw) and any(c in string.ascii_uppercase for c in pw)
        assert any(c in string.digits for c in pw) and any(c in string.punctuation for c in pw)


def test_generator_options_and_errors():
    assert generate_password(30, symbols=False).isalnum()
    assert not set(generate_password(60, avoid_ambiguous=True)) & set("Il1O0o")
    assert generate_password(20, lower=False, upper=False, symbols=False).isdigit()
    for kwargs in ({"length": 5}, {"length": MAX_LENGTH + 1}, {"length": "20"},
                   {"lower": False, "upper": False, "digits": False, "symbols": False}):
        with pytest.raises(ValueError):
            generate_password(**{"length": 20, **kwargs})
