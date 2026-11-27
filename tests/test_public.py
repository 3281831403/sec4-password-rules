from pwdrule import (
    char_classes,
    check_dictionary,
    check_length,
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


def test_length_respects_minimum():
    policy = make_policy()

    assert check_length("abcdefgh", policy) is True
    assert check_length("abcdefg", policy) is False


def test_dictionary_blocks_common_passwords():
    words = ["password", "123456"]

    assert check_dictionary("password", words) is True
    assert check_dictionary("Password", words) is True


def test_score_rewards_character_variety():
    policy = make_policy()

    assert score("aB3!xY7@", policy) > score("aaaaaaaa", policy)


def test_batch_checks_passwords_independently():
    policy = make_policy()
    strong = "aB3!xY7@zQ9#"
    weak = "aaaaaaaaaaaa"

    result = password_batch([strong, weak], policy)

    assert result[strong] is True
    assert result[weak] is False