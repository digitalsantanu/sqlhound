from sqlhound.core import stats


def test_median_and_mad():
    assert stats.median([3, 1, 2]) == 2
    assert stats.median([4, 1, 3, 2]) == 2.5
    assert stats.mad([1, 1, 1, 1]) == 0


def test_permutation_separates_clear_effect():
    control = [0.010, 0.011, 0.010, 0.012, 0.009]
    delayed = [2.01, 2.02, 2.00, 2.03, 2.01]
    assert stats.permutation_p(control, delayed) <= 0.05


def test_permutation_does_not_fire_on_noise():
    a = [0.10, 0.11, 0.09, 0.10, 0.12]
    b = [0.11, 0.10, 0.12, 0.09, 0.10]
    assert stats.permutation_p(a, b) > 0.05


def test_similarity_and_normalize():
    page = "hello <b>world</b> id=abc123"
    assert stats.similarity(page, page) == 1.0
    assert stats.similarity(page, page + " extra") < 1.0
    token = "session 9f8e7d6c5b4a39281706f5e4d3c2b1a0 end"
    assert stats.normalize(token) == stats.normalize("session 0123456789abcdef0123456789abcdef end")


def test_length_gap():
    assert stats.length_gap("abcd", "abcd") == 0.0
    assert stats.length_gap("ab", "abcd") == 0.5
    assert stats.length_gap("", "") == 0.0
