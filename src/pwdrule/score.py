"""Password strength scoring primitives.

Every public helper accepts a policy mapping carrying the minimum length,
the score threshold, the score ceiling and the common-password dictionary.
"""

from __future__ import annotations

DEFAULT_MAX_SCORE = 100
LOW_THRESHOLD = 50
MIN_LENGTH = 8

# Characters commonly used to decorate a dictionary word ("password1",
# "!password", "password!!").  They carry no strength on their own.
_DECORATION = "0123456789!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ "


def _meets_minimum(value: int, minimum: int) -> bool:
    return value >= minimum


def char_classes(password: str) -> int:
    """Return how many character categories the password covers.

    Categories are lowercase letters, uppercase letters, digits and
    symbols.  A password only earns credit for categories it really uses,
    so repeating one kind of character cannot inflate the score.
    """
    if not password:
        return 0
    classes = 0
    if any(character.islower() for character in password):
        classes += 1
    if any(character.isupper() for character in password):
        classes += 1
    if any(character.isdigit() for character in password):
        classes += 1
    if any(not character.isalnum() for character in password):
        classes += 1
    return classes


def check_length(password: str, policy: dict) -> bool:
    """Return True when the password meets the policy minimum length."""
    minimum = policy.get("min_length", 0)
    return _meets_minimum(len(password), minimum)


# Substitutions used to disguise dictionary words ("P@ssw0rd").
_LEET_FOLD = str.maketrans(
    {"@": "a", "4": "a", "0": "o", "3": "e", "5": "s", "$": "s", "7": "t"}
)


def _dictionary_forms(password: str) -> tuple[str, ...]:
    """Return normalised versions of the password used for dictionary checks."""
    candidate = password.casefold()
    stripped = candidate.lstrip(_DECORATION)
    return candidate, stripped, stripped.translate(_LEET_FOLD)


def check_dictionary(password: str, words) -> bool:
    """Return True when the password matches an entry in the dictionary.

    Matching is case-insensitive and ignores decorative characters wrapped
    around a dictionary word, so "Password1" and "!password" are both
    recognised as the common word "password".  Common letter-for-symbol
    substitutions ("P@ssw0rd") are folded as well.
    """
    if not password:
        return False
    forms = _dictionary_forms(password)
    for word in words:
        if not word:
            continue
        entry = str(word).casefold()
        if any(form.startswith(entry) for form in forms):
            return True
    return False


def _periodic_block_penalty(password: str) -> int:
    """Penalise a password that is a short block repeated end to end."""
    length = len(password)
    for period in range(1, length // 2 + 1):
        if length % period != 0:
            continue
        block = password[:period]
        if all(
            password[start : start + period] == block
            for start in range(period, length, period)
        ):
            return 5 * (length - period)
    return 0


def penalty_repeats(password: str) -> int:
    """Return the score penalty contributed by runs, sequences and repeats."""
    repeat_penalty = 0
    run = 1
    for index in range(1, len(password)):
        if password[index] == password[index - 1]:
            run += 1
        else:
            run = 1
        if run >= 3:
            repeat_penalty += 5

    sequence_penalty = 0
    for index in range(2, len(password)):
        step = ord(password[index]) - ord(password[index - 1])
        previous = ord(password[index - 1]) - ord(password[index - 2])
        if abs(step) == 1 and step == previous:
            sequence_penalty += 5
    return repeat_penalty + sequence_penalty + _periodic_block_penalty(password)


def score(password: str, policy: dict) -> int:
    """Return the strength score for a single password."""
    if not password:
        return 0
    if check_dictionary(password, policy.get("dictionary", [])):
        return 0
    base = len(password) * 5 + char_classes(password) * 12
    total = base - penalty_repeats(password)
    maximum = policy.get("max_score", DEFAULT_MAX_SCORE)
    return max(0, min(total, maximum))


def check_threshold(score: int, policy: dict) -> bool:
    """Return True when the score reaches the policy threshold."""
    threshold = policy.get("threshold", 0)
    return _meets_minimum(score, threshold)


def validate_policy(policy: dict) -> list[str]:
    """Return the list of problems found in a policy mapping."""
    issues = []
    if "dictionary" not in policy:
        issues.append("no_dictionary")
    if policy.get("threshold", 0) < LOW_THRESHOLD:
        issues.append("low_threshold")
    if policy.get("min_length", 0) < MIN_LENGTH:
        issues.append("no_min_length")
    return issues


def password_batch(passwords, policy: dict) -> dict:
    """Validate a group of passwords and map each one to its result.

    Each password is scored on its own; no result depends on the other
    entries in the batch.
    """
    dictionary = policy.get("dictionary", [])
    results = {}
    for password in passwords:
        accepted = (
            check_length(password, policy)
            and not check_dictionary(password, dictionary)
            and check_threshold(score(password, policy), policy)
        )
        results[password] = accepted
    return results
