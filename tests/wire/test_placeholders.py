"""Tests for wire.placeholders — binding resolution and JSONPath extraction."""

import pytest

from fidelity_tests_runner.wire.placeholders import UnresolvedBinding, jsonpath_get, substitute


def test_simple_family():
    assert (
        substitute("arn:aws:iam::{{account}}:role/r", {"account": "123"})
        == "arn:aws:iam::123:role/r"
    )


def test_family_with_member():
    assert substitute("{{name:2}}", {"name:2": "val"}) == "val"


def test_family_fallback_when_member_missing():
    assert substitute("{{name:5}}", {"name": "base"}) == "base"


def test_urlencode():
    assert substitute("{{$urlencode:path}}", {"path": "a/b c"}) == "a%2Fb%20c"


def test_generated_uuid():
    result = substitute("{{$generated_uuid}}", {})
    assert len(result) == 36 and result.count("-") == 4


def test_strict_raises_on_missing():
    with pytest.raises(UnresolvedBinding):
        substitute("{{missing}}", {}, strict=True)


def test_non_strict_leaves_placeholder():
    assert substitute("{{missing}}", {}, strict=False) == "{{missing}}"


def test_recursive_dict():
    result = substitute({"key": "{{a}}", "{{b}}": "val"}, {"a": "1", "b": "k2"})
    assert result == {"key": "1", "k2": "val"}


def test_recursive_list():
    result = substitute(["{{x}}", "lit"], {"x": "resolved"})
    assert result == ["resolved", "lit"]


def test_non_string_passthrough():
    assert substitute(42, {}) == 42
    assert substitute(None, {}) is None


def test_simple_key():
    assert jsonpath_get({"a": 1}, "$.a") == 1


def test_nested_key():
    assert jsonpath_get({"a": {"b": {"c": 3}}}, "$.a.b.c") == 3


def test_array_index():
    assert jsonpath_get({"items": [10, 20, 30]}, "$.items[1]") == 20


def test_missing_key():
    assert jsonpath_get({"a": 1}, "$.b") is None


def test_out_of_bounds():
    assert jsonpath_get({"a": [1]}, "$.a[5]") is None


def test_non_dollar_prefix():
    assert jsonpath_get({"a": 1}, "a") is None


def test_none_intermediate():
    assert jsonpath_get({"a": None}, "$.a.b") is None
