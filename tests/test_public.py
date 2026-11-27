from pwdrule import (
    char_classes,
    check_dictionary,
    check_length,
    check_threshold,
    password_batch,
    score,
)


def make_policy(**overrides):
    policy = {
        "min_length": 8,
        "threshold": 60,
        "max_score": 100,
        "dictionary": ["password", "123456", "qwerty", "letmein", "admin"],
    }
    policy.update(overrides)
    return policy


def test_char_classes_counts_categories():
    assert char_classes("aaaa") == 1
    assert char_classes("aA1!") == 4
    assert char_classes("aaaaaaaaaaaaaaaa") == 1


def test_length_respects_minimum():
    policy = make_policy()

    assert check_length("abcdefgh", policy) is True
    assert check_length("abcdefg", policy) is False


def test_dictionary_blocks_common_passwords():
    words = ["password", "123456"]

    assert check_dictionary("password", words) is True
    assert check_dictionary("Password", words) is True


def test_dictionary_blocks_decorated_and_disguised_variants():
    words = ["password"]

    for candidate in ("password1", "Password123", "!password", "P@ssw0rd"):
        assert check_dictionary(candidate, words) is True, candidate


def test_score_rewards_character_variety():
    policy = make_policy()

    assert score("aB3!xY7@", policy) > score("aaaaaaaa", policy)


def test_score_penalises_repeats_and_sequences():
    policy = make_policy()

    assert score("abcdefgh", policy) < score("aB3!xY7@", policy)
    assert score("aaaaaaaa", policy) < score("aB3!xY7@", policy)


def test_threshold_comes_from_policy():
    policy = make_policy()

    assert check_threshold(60, policy) is True
    assert check_threshold(59, policy) is False


def test_empty_password_scores_zero():
    assert score("", make_policy()) == 0


def test_dictionary_passwords_never_pass():
    policy = make_policy()

    for candidate in ("password1", "Password123", "qwerty123", "admin2024"):
        assert password_batch([candidate], policy)[candidate] is False, candidate


def test_batch_checks_passwords_independently():
    policy = make_policy()
    strong = "aB3!xY7@zQ9#"
    weak = "aaaaaaaaaaaa"

    result = password_batch([strong, weak], policy)

    assert result[strong] is True
    assert result[weak] is False


def test_batch_result_does_not_depend_on_order():
    policy = make_policy()
    strong = "aB3!xY7@zQ9#"
    weak = "aaaaaaaaaaaa"

    forward = password_batch([strong, weak], policy)
    reverse = password_batch([weak, strong], policy)

    assert forward == reverse


def test_scoring_is_deterministic():
    policy = make_policy()

    assert score("abcabcabcabc", policy) == score("abcabcabcabc", policy)
