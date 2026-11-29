import pytest

from sqlhound.detect.engine import _mask_dynamic, _volatile_runs


def test_stable_page_is_not_masked():
    texts = ["<p>product 42 phone</p>"] * 3
    assert _volatile_runs(texts) == (False, False)
    assert _mask_dynamic(texts[0], (False, False)) == texts[0]


def test_counters_and_tokens_are_detected_as_volatile():
    texts = [
        "<b>count 1</b><i>abcdefgh12</i>",
        "<b>count 2</b><i>zzzzzzzz99</i>",
        "<b>count 3</b><i>qqqqqqqq77</i>",
    ]
    flags = _volatile_runs(texts)
    assert flags == (True, True)
    masked = [_mask_dynamic(text, flags) for text in texts]
    assert masked[0] == masked[1] == masked[2]


def test_digits_only_page_masks_digits_not_words():
    texts = ["<p>order 10 shipped</p>", "<p>order 11 shipped</p>"]
    flags = _volatile_runs(texts)
    assert flags == (True, False)
    assert _mask_dynamic(texts[0], flags) == "<p>order <DYN> shipped</p>"


def test_short_tokens_are_left_alone():
    texts = ["<p>a1 b2</p>", "<p>a3 b4</p>"]
    flags = _volatile_runs(texts)
    assert flags == (True, False)
    # every digit run is masked once the class is volatile, including "2"
    assert _mask_dynamic(texts[0], flags) == "<p>a<DYN> b<DYN></p>"
