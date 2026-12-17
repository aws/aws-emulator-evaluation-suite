"""Structural response diff with subset semantics and match policies.

Where a resource lives is graded as present and well-formed; sent values stay exact.

``expect_absent`` grades the actual response whether or not the golden carries the key.

Differences an SDK cannot see: the namespace of a body ``__type``, a nested type hint, an empty
continuation token, the case of a JSON error's message key, and the two XML media types.

XML list policies and `shape` mode read a list of one as its item and an empty one as none.

``{{$domain}}`` in a ``shape:regex`` policy matches any host: a regex grades an address by its
labels, never by the domain they sit under.

A golden parsed from an empty body against a target that answers with a body.

A large unordered list with a policy per element grades fast, with the same verdict; a value whose
pieces are not host-shaped (a JSON document) names no host.
"""

import copy
import json
import pickle
import re
import time

import pytest

from fidelity_tests_runner.wire.caller import StepResponse
from fidelity_tests_runner.wire.diff import (
    _EMULATOR_HOST_PATTERN,
    DOMAIN_PATTERN,
    ENDPOINT_DOMAINS,
    UnknownPolicy,
    _empty_collection_kind,
    _has_unique_identities,
    _hosts,
    _is_emulator_authority,
    _shape_validates,
    diff_actual_only,
    diff_bodies,
    diff_headers,
    environment_exempt,
    is_address,
    mask_environment,
    policy_defect,
)
from fidelity_tests_runner.wire.encoding import parse_response_body
from fidelity_tests_runner.wire.paginate import message_case_free, page_token_names, xml_protocol
from fidelity_tests_runner.wire.replay import (
    UNEXPECTED_BODY,
    _describe_diffs,
    _run_step,
    poll_capped_reason,
    replay_fixture,
    resolve_policy,
)


@pytest.mark.parametrize("value", ["", [], {}, {"member": []}])
def test_every_wire_spelling_of_emptiness_is_empty(value):
    assert _empty_collection_kind(value) is not None


@pytest.mark.parametrize(
    "value", [0, False, None, " ", {"member": [1]}, {"member": [], "x": 1}, [0]]
)
def test_emptiness_is_for_collections_not_falsiness(value):
    assert _empty_collection_kind(value) is None


@pytest.mark.parametrize(
    "value,kind",
    [
        ([], "list"),
        ({"member": []}, "list"),  # the XML spelling of an empty list
        ({}, "map"),
        ("", "str"),
        (None, None),
        (False, None),
        (0, None),
        ([0], None),
        ({"member": [1]}, None),
        ({"member": [], "x": 1}, None),
    ],
)
def test_empty_collection_kind_distinguishes_the_spellings(value, kind):
    """Each empty collection has a kind, so ``[]``, ``{}`` and ``""`` stay distinct."""
    assert _empty_collection_kind(value) == kind


@pytest.mark.parametrize(
    "expected,actual",
    [
        # The ONE deliberate equivalence: an empty list has two wire spellings, because awsQuery and
        # the XML protocols render it as `<Tags/>`, which parses to `{"member": []}`.
        ({"member": []}, []),
        ([], {"member": []}),
    ],
)
def test_the_two_spellings_of_an_empty_LIST_never_diff(expected, actual):
    assert diff_bodies({"k": expected}, {"k": actual}, [], []) == []


@pytest.mark.parametrize(
    "expected,actual",
    [
        ("", {}),
        ("", []),
        ([], ""),
        ({}, []),
        ([], {}),
        ({}, ""),
    ],
)
def test_different_KINDS_of_empty_do_diff(expected, actual):
    """``[]``, ``{}`` and ``""`` are different answers to an SDK caller."""
    assert diff_bodies({"k": expected}, {"k": actual}, [], []) != []


def test_an_omitted_key_does_NOT_equal_an_empty_collection_in_the_golden():
    """An omitted key does not match an empty collection in the golden."""
    assert diff_bodies(
        {"BackupDescription": {"SourceTableFeatureDetails": {}}},
        {"BackupDescription": {}},
        [],
        [],
    ) == [("$.BackupDescription.SourceTableFeatureDetails", "missing")]


def test_expect_absent_is_how_a_fixture_asks_for_an_omitted_key():
    override = [{"path": "$.R.T", "policy": "expect_absent"}]
    assert diff_bodies({"R": {"T": []}}, {"R": {}}, [], override) == []
    assert diff_bodies({"R": {"T": []}}, {"R": {"T": []}}, [], override) == [
        ("$.R.T", "unexpected_present")
    ]


def test_map_exact_catches_a_key_the_caller_never_set():
    """``shape:map-exact`` flags a key the caller never set, such as an extra tag."""
    override = [{"path": "$.T", "policy": "shape:map-exact"}]
    assert diff_bodies({"T": {"a": "1"}}, {"T": {"a": "1"}}, [], override) == []
    assert diff_bodies({"T": {"a": "1"}}, {"T": {"a": "1", "b": "2"}}, [], override) == [
        ("$.T.b", "extra")
    ]
    assert diff_bodies({"T": {"a": "1"}}, {"T": {}}, [], override) == [("$.T.a", "missing")]


def test_an_omitted_key_equals_a_null_in_the_golden():
    assert (
        diff_bodies(
            {"Status": "IN_PROGRESS", "StatusReason": None}, {"Status": "IN_PROGRESS"}, [], []
        )
        == []
    )


def test_a_genuinely_missing_key_is_still_a_diff():
    assert diff_bodies({"TableName": "orders"}, {"Other": 1}, [], []) == [
        ("$.TableName", "missing")
    ]


def test_an_empty_actual_collapses_to_one_signal():
    assert diff_bodies({"A": 1, "B": 2, "C": 3}, {}, [], []) == [("$", "empty_body")]
    assert diff_bodies({"A": 1}, None, [], []) == [("$", "empty_body")]
    assert diff_bodies({"A": 1}, "", [], []) == [("$", "empty_body")]


def test_a_surplus_list_element_is_flagged_extra():
    assert diff_bodies({"Tags": []}, {"Tags": [{"Key": "leftover"}]}, [], []) == [
        ("$.Tags[0]", "extra")
    ]


def test_extras_after_common_prefix():
    diffs = diff_bodies({"L": [1, 2]}, {"L": [1, 9, 3, 4]}, [], [])
    assert diffs == [("$.L[1]", "value_mismatch"), ("$.L[2]", "extra"), ("$.L[3]", "extra")]


def test_short_actual_reports_missing():
    assert diff_bodies({"L": [1, 2, 3]}, {"L": [1]}, [], []) == [
        ("$.L[1]", "missing"),
        ("$.L[2]", "missing"),
    ]


def test_array_unordered_tolerates_extras():
    overrides = [{"path": "$.L", "policy": "shape:array-unordered"}]
    assert (
        diff_bodies(
            {"L": [{"Id": "b"}]}, {"L": [{"Id": "a"}, {"Id": "b"}, {"Id": "c"}]}, [], overrides
        )
        == []
    )


def test_type_policy_compares_json_type_only():
    overrides = [{"path": "$.Size", "policy": "type"}]
    assert diff_bodies({"Size": 41}, {"Size": 99}, [], overrides) == []
    assert diff_bodies({"Size": 41}, {"Size": "41"}, [], overrides) == [("$.Size", "type_mismatch")]


def test_type_policy_booleans_vs_numbers():
    overrides = [{"path": "$.Flag", "policy": "type"}]
    assert diff_bodies({"Flag": True}, {"Flag": 1}, [], overrides) == [("$.Flag", "type_mismatch")]


def test_regex_must_match_whole_value():
    overrides = [{"path": "$.Id", "policy": "shape:regex:[0-9]{4}"}]
    assert diff_bodies({"Id": "1234"}, {"Id": "1234"}, [], overrides) == []
    assert diff_bodies({"Id": "1234"}, {"Id": "prefix-1234-suffix"}, [], overrides) == [
        ("$.Id", "value_mismatch")
    ]


def test_content_length_regex_relaxation():
    assert _shape_validates("shape:regex:^.+$", "297") is True
    assert _shape_validates("shape:regex:^.+$", "") is False


@pytest.mark.parametrize(
    "policy", ["shape:not-a-real-shape", "shape:timestamp", "shape:regex:", "shape:regex:(unclosed"]
)
def test_an_unknown_or_malformed_policy_is_a_fixture_defect_not_an_exact_compare(policy):
    with pytest.raises(UnknownPolicy):
        diff_bodies({"V": "golden"}, {"V": "golden"}, [], [{"path": "$.V", "policy": policy}])


@pytest.mark.parametrize(
    "policy,good,bad",
    [
        ("shape:arn", "arn:aws:iam::000000000000:policy/p", "not-an-arn"),
        ("shape:arn", "arn::s3:::my-bucket/key", "arn:aws:iam::000000000000:"),
        ("shape:uuid", "d5c466ad-31e3-4163-a07b-4430d79d010c", "d5c466ad31e34163a07b4430d79d010c"),
        ("shape:timestamp-iso8601", "2026-07-31T16:34:24.188Z", "31/07/2026"),
        ("shape:timestamp-iso8601", "2026-07-31 16:34:24+02:00", "2026-07-31T16:34:24.188Zjunk"),
        ("shape:timestamp-epoch", "1785527501", "-1"),
        ("shape:timestamp-epoch", 1785527501.5, "not-a-number"),
        ("shape:timestamp-epoch-ms", 1785527501.123, 1785527501.123456),
        ("shape:timestamp-epoch-ms", 1785527501, "-1"),
        ("shape:timestamp-epoch-ms", "1785527501.5", "1785527501.0001"),
        ("shape:timestamp-epoch-ms", "1785527501.120000", "1785527501.123000000000000000001"),
        ("shape:timestamp-epoch-ms", "0.00000", "0.0001"),
        ("shape:integer", "41", "4.5"),
        ("shape:integer", 41, True),
        ("shape:number", 5.0, "not-a-number"),
        ("shape:number", "5.0", True),
        ("shape:number", 41, None),
        ("shape:boolean", True, "true"),
        ("shape:boolean", False, 0),
    ],
)
def test_scalar_shape_predicates(policy, good, bad):
    assert _shape_validates(policy, good) is True, (policy, good)
    assert _shape_validates(policy, bad) is False, (policy, bad)


def test_non_empty_list_rejects_empty_actual():
    overrides = [{"path": "$.L", "policy": "shape:non-empty-list"}]
    assert diff_bodies({"L": [{"Id": "a"}]}, {"L": [{"Id": "z"}, {"Id": "y"}]}, [], overrides) == []
    assert diff_bodies({"L": [{"Id": "a"}]}, {"L": []}, [], overrides) == [
        ("$.L", "value_mismatch")
    ]
    assert diff_bodies({"L": [{"Id": "a"}]}, {"L": "nope"}, [], overrides) == [
        ("$.L", "type_mismatch")
    ]


def test_list_shape_requires_golden_element_keys():
    overrides = [{"path": "$.L", "policy": "shape:list"}]
    golden = {"L": [{"Id": "a", "Name": "n"}]}
    assert diff_bodies(golden, {"L": [{"Id": "z", "Name": "other"}]}, [], overrides) == []
    assert diff_bodies(golden, {"L": [{"Id": "z"}]}, [], overrides) == [
        ("$.L[0]", "value_mismatch")
    ]
    assert diff_bodies(golden, {"L": []}, [], overrides) == []


@pytest.mark.parametrize("policy", ["shape:list", "shape:non-empty-list"])
@pytest.mark.parametrize(
    "item",
    [
        {"Id": "z"},
        {"Id": "z", "Desc": None},
        {"Id": "z", "Desc": "set"},
        {"Id": "z", "Desc": {"Nested": 1}},
    ],
    ids=["absent", "null", "scalar", "object"],
)
def test_list_shape_reads_a_golden_null_member_as_absent(policy, item):
    """A golden null requires nothing, as an absent key does under subset semantics."""
    overrides = [{"path": "$.L", "policy": policy}]
    golden = {"L": [{"Id": "a", "Desc": None, "Cfg": {"Mode": "x", "Arn": None}}]}
    actual = {"L": [{**item, "Cfg": {"Mode": "y"}}]}
    assert diff_bodies(golden, actual, [], overrides) == []


@pytest.mark.parametrize("policy", ["shape:list", "shape:non-empty-list"])
def test_list_shape_still_requires_a_non_null_golden_member(policy):
    overrides = [{"path": "$.L", "policy": policy}]
    golden = {"L": [{"Id": "a", "Desc": None, "Cfg": {"Mode": "x", "Arn": None}}]}
    assert diff_bodies(golden, {"L": [{"Desc": None, "Cfg": {"Mode": "y"}}]}, [], overrides) == [
        ("$.L[0]", "value_mismatch")
    ]
    assert diff_bodies(golden, {"L": [{"Id": "z", "Cfg": {}}]}, [], overrides) == [
        ("$.L[0]", "value_mismatch")
    ]


def test_list_shape_requires_nothing_of_a_member_one_golden_element_holds_as_null():
    overrides = [{"path": "$.L", "policy": "shape:list"}]
    golden = {"L": [{"Id": "a", "Desc": None}, {"Id": "b", "Desc": "d"}]}
    assert diff_bodies(golden, {"L": [{"Id": "z"}, {"Id": "y", "Desc": []}]}, [], overrides) == []
    assert diff_bodies(golden, {"L": [{"Desc": "d"}]}, [], overrides) == [
        ("$.L[0]", "value_mismatch")
    ]


def test_shape_mode_arrays_read_a_golden_null_member_as_absent():
    golden = {"L": [{"Id": "a", "Desc": None, "Cfg": {"Mode": "x", "Arn": None}}]}
    for item in (
        {"Id": "z"},
        {"Id": "z", "Desc": None},
        {"Id": "z", "Desc": "set"},
        {"Id": "z", "Desc": {"N": 1}},
    ):
        actual = {"L": [{**item, "Cfg": {"Mode": "y"}}]}
        assert diff_bodies(golden, actual, [], [], shape_only=True) == []
    assert diff_bodies(golden, {"L": [{"Desc": None}]}, [], [], shape_only=True) == [
        ("$.L[0]", "type_mismatch")
    ]


def test_json_document_policy_ignores_formatting():
    overrides = [{"path": "$.Policy", "policy": "shape:json-document"}]
    golden = {"Policy": '{"Version":"2012-10-17","Statement":[]}'}
    actual = {"Policy": '{\n  "Statement": [],\n  "Version": "2012-10-17"\n}'}
    assert diff_bodies(golden, actual, [], overrides) == []
    assert diff_bodies(golden, {"Policy": '{"Version":"2008-10-17"}'}, [], overrides) == [
        ("$.Policy", "value_mismatch")
    ]


def test_tags_in_different_order_are_not_a_divergence():
    golden = {
        "Tags": {"member": [{"Value": "03", "Key": "batch"}, {"Value": "stage", "Key": "env"}]}
    }
    actual = {
        "Tags": {"member": [{"Key": "env", "Value": "stage"}, {"Key": "batch", "Value": "03"}]}
    }
    assert diff_bodies(golden, actual, [], []) == []


def test_identity_pairing_catches_wrong_value():
    golden = {"L": [{"Key": "a", "V": 1}, {"Key": "b", "V": 2}]}
    assert diff_bodies(golden, {"L": [{"Key": "b", "V": 99}, {"Key": "a", "V": 1}]}, [], []) == [
        ("$.L[1].V", "value_mismatch")
    ]


def test_identity_pairing_reports_missing_and_extra():
    golden = {"L": [{"Key": "a"}, {"Key": "b"}]}
    diffs = diff_bodies(golden, {"L": [{"Key": "a"}, {"Key": "zzz"}]}, [], [])
    assert ("$.L[1]", "missing") in diffs
    assert ("$.L[1]", "extra") in diffs


def test_override_on_identity_field_disables_pairing():
    golden = {"L": [{"Id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "N": 1}]}
    actual = {"L": [{"Id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "N": 1}]}
    overrides = [{"path": "$.L[0].Id", "policy": "shape:uuid"}]
    assert diff_bodies(golden, actual, [], overrides) == []


def test_non_unique_identities_fall_back_to_positional():
    golden = {"L": [{"Key": "dup", "V": 1}, {"Key": "dup", "V": 2}]}
    assert (
        diff_bodies(golden, {"L": [{"Key": "dup", "V": 1}, {"Key": "dup", "V": 2}]}, [], []) == []
    )
    assert diff_bodies(golden, {"L": [{"Key": "dup", "V": 2}, {"Key": "dup", "V": 1}]}, [], []) == [
        ("$.L[0].V", "value_mismatch"),
        ("$.L[1].V", "value_mismatch"),
    ]


def test_boolean_identity_is_rejected():
    assert _has_unique_identities("Key", [{"Key": True}, {"Key": False}]) is False
    assert _has_unique_identities("Key", [{"Key": 1}, {"Key": 2}]) is True
    assert _has_unique_identities("Key", [{"Key": 1.5}, {"Key": 2.5}]) is False


def test_shape_mode_ignores_scalar_values():
    golden = {"Table": {"Name": "orders", "Size": 12, "Tags": ["a"]}}
    served = {"Table": {"Name": "invoices", "Size": 99, "Tags": ["x", "y", "z"]}}
    assert diff_bodies(golden, served, [], [], shape_only=True) == []
    assert diff_bodies(golden, served, [], []) != []


def test_shape_mode_fails_type_mismatch_and_missing():
    golden = {"Table": {"Name": "orders", "Size": 12}}
    assert diff_bodies(
        golden, {"Table": {"Name": "x", "Size": "big"}}, [], [], shape_only=True
    ) == [("$.Table.Size", "type_mismatch")]
    assert diff_bodies(golden, {"Table": {"Name": "x"}}, [], [], shape_only=True) == [
        ("$.Table.Size", "missing")
    ]


def test_shape_mode_arrays_length_tolerant():
    golden = {"L": [{"Id": "a", "N": 1}]}
    assert diff_bodies(golden, {"L": []}, [], [], shape_only=True) == []
    assert (
        diff_bodies(
            golden, {"L": [{"Id": "z", "N": 9}, {"Id": "y", "N": 8}]}, [], [], shape_only=True
        )
        == []
    )
    assert diff_bodies(golden, {"L": [{"Id": "z"}]}, [], [], shape_only=True) == [
        ("$.L[0]", "type_mismatch")
    ]


def test_shape_mode_honors_ignore_and_overrides():
    golden = {"A": 1, "B": "x"}
    assert diff_bodies(golden, {"A": "wrong-type"}, ["$.A", "$.B"], [], shape_only=True) == []
    overrides = [{"path": "$.B", "policy": "shape:uuid"}]
    assert diff_bodies(golden, {"A": 2, "B": "not-a-uuid"}, [], overrides, shape_only=True) == [
        ("$.B", "value_mismatch")
    ]


def test_header_content_type_matches_by_essence():
    exp = {"content-type": "application/x-amz-json-1.0"}
    act = {"content-type": "application/x-amz-json-1.0; charset=utf-8"}
    assert diff_headers(exp, act, [], []) == []


def test_header_error_type_matches_by_shape_name():
    exp = {"x-amzn-errortype": "ValidationException:http://example.com/errors/something"}
    act = {"x-amzn-errortype": "ValidationException"}
    assert diff_headers(exp, act, [], []) == []


def test_header_missing_is_reported():
    assert diff_headers({"x-custom": "val"}, {}, [], []) == [("$headers.x-custom", "missing")]


def test_header_ignore_policy():
    overrides = [{"path": "$headers.x-custom", "policy": "ignore"}]
    assert diff_headers({"x-custom": "val"}, {}, [], overrides) == []


_REQUIRED_LENGTH = [{"path": "$headers.content-length", "policy": "shape:regex:^.+$"}]


@pytest.mark.parametrize("status", [100, 101, 103, 204, 304])
@pytest.mark.parametrize("actual", [{}, {"content-length": "0"}, {"Content-Length": "0"}])
def test_content_length_on_a_bodiless_status_is_not_graded(status, actual):
    exp = {"content-length": "0"}
    actual = {k.lower(): v for k, v in actual.items()}
    assert diff_headers(exp, actual, [], _REQUIRED_LENGTH, status=status) == []
    assert diff_headers(exp, actual, [], [], status=status) == []


@pytest.mark.parametrize("status", [None, 200, 202, 205, 400])
def test_content_length_on_any_other_status_is_still_graded(status):
    exp = {"content-length": "0"}
    assert diff_headers(exp, {}, [], _REQUIRED_LENGTH, status=status) == [
        ("$headers.content-length", "missing")
    ]


def test_a_bodiless_status_exempts_only_content_length():
    exp = {"content-length": "0", "content-type": "application/json"}
    assert diff_headers(exp, {}, [], _REQUIRED_LENGTH, status=204) == [
        ("$headers.content-type", "missing")
    ]


def _diff(expected, actual, overrides):
    diffs: list = []
    from fidelity_tests_runner.wire.diff import _diff

    _diff("$", expected, actual, [], overrides, diffs, False)
    return diffs


def test_array_unordered_tolerates_extra_elements():
    """The default unordered policy is subset-only: extra elements pass."""
    diffs = _diff({"L": ["a"]}, {"L": ["a", "b", "c"]}, {"$.L": "shape:array-unordered"})
    assert diffs == []


def test_array_unordered_exact_reports_the_extras():
    """An emulator that ignores the filter and returns everything satisfies "every expected element
    is present". Under -exact it does not.
    """
    diffs = _diff({"L": ["a"]}, {"L": ["a", "b", "c"]}, {"$.L": "shape:array-unordered-exact"})
    assert [d[1] for d in diffs] == ["extra", "extra"], diffs
    assert {d[0] for d in diffs} == {"$.L[1]", "$.L[2]"}


def test_array_unordered_exact_still_ignores_order():
    diffs = _diff({"L": ["a", "b"]}, {"L": ["b", "a"]}, {"$.L": "shape:array-unordered-exact"})
    assert diffs == []


@pytest.mark.parametrize(
    "make",
    [
        lambda i: {"Name": f"n{i}", "v": i},  # an identity field
        lambda i: {"Offering": f"o{i}", "v": i},  # none: the same JSON, or the same index
    ],
)
def test_a_long_list_that_matches_compares_each_element_about_once(monkeypatch, make):
    import fidelity_tests_runner.wire.diff as d

    n, calls = 2000, {"n": 0}
    real = d._diff

    def counted(path, *a, **kw):
        calls["n"] += path.startswith("$.L[") and path.endswith("]") and path.count("[") == 1
        return real(path, *a, **kw)

    monkeypatch.setattr(d, "_diff", counted)
    expected = [make(i) for i in range(n)]
    actual = expected[1::2] + expected[::2]
    diffs = _diff({"L": expected}, {"L": actual}, {"$.L": "shape:array-unordered-exact"})
    assert diffs == [] and n <= calls["n"] <= 2 * n


def test_a_list_differing_in_one_element_reports_only_it():
    expected = [{"Offering": f"o{i}", "v": i} for i in range(50)]
    actual = [dict(e) for e in reversed(expected)]
    actual[10]["v"] = -1
    diffs = _diff({"L": expected}, {"L": actual}, {"$.L": "shape:array-unordered-exact"})
    assert sorted(r for _, r in diffs) == ["extra", "missing"]


def test_array_unordered_exact_still_reports_missing():
    diffs = _diff({"L": ["a", "b"]}, {"L": ["a"]}, {"$.L": "shape:array-unordered-exact"})
    assert [d[1] for d in diffs] == ["missing"]


def test_array_unordered_exact_on_dict_elements_pairs_before_judging_extras():
    """Elements are matched by full recursive comparison, not identity, so a near-miss must report
    the miss rather than silently pairing with the wrong element and calling the rest extra.
    """
    diffs = _diff(
        {"L": [{"k": 1}, {"k": 2}]},
        {"L": [{"k": 2}, {"k": 3}]},
        {"$.L": "shape:array-unordered-exact"},
    )
    kinds = sorted(d[1] for d in diffs)
    assert kinds == ["extra", "missing"], diffs


def test_array_unordered_exact_empty_both_sides():
    assert _diff({"L": []}, {"L": []}, {"$.L": "shape:array-unordered-exact"}) == []


def test_array_unordered_exact_a_non_list_actual_is_a_type_mismatch_not_an_extra():
    diffs = _diff({"L": ["a"]}, {"L": "a"}, {"$.L": "shape:array-unordered-exact"})
    assert [d[1] for d in diffs] == ["type_mismatch"]


def test_array_unordered_pairs_by_maximum_matching_not_first_come():
    """Unordered arrays pair by maximum matching, so a subset-matching element cannot steal a
    partner.
    """
    expected = {"L": [{"a": 1}, {"a": 1, "b": 2}]}
    actual = {"L": [{"a": 1, "b": 2}, {"a": 1}]}
    assert _diff(expected, actual, {"$.L": "shape:array-unordered-exact"}) == []
    assert _diff(expected, actual, {"$.L": "shape:array-unordered"}) == []


def test_array_unordered_maximum_matching_still_finds_a_genuine_shortfall():
    """The matching must not paper over a real miss: two expected elements needing the same single
    actual element is a genuine `missing`, not a pairing artefact.
    """
    diffs = _diff(
        {"L": [{"a": 1, "b": 2}, {"a": 1, "b": 2}]},
        {"L": [{"a": 1, "b": 2}]},
        {"$.L": "shape:array-unordered-exact"},
    )
    assert [d[1] for d in diffs] == ["missing"], diffs


def test_shape_number_generalises_a_fractional_golden():
    """``shape:number`` accepts any number, integer or fractional, but never a bool."""
    overrides = [{"path": "$.Quota.Value", "policy": "shape:number"}]
    assert diff_bodies({"Quota": {"Value": 5.0}}, {"Quota": {"Value": 120.0}}, [], overrides) == []
    assert diff_bodies({"Quota": {"Value": 5.0}}, {"Quota": {"Value": 5}}, [], overrides) == []
    assert diff_bodies({"Quota": {"Value": 5.0}}, {"Quota": {"Value": "12.5"}}, [], overrides) == []
    # still has teeth: a non-numeric, a bool, and an absent value all fail
    assert diff_bodies({"Quota": {"Value": 5.0}}, {"Quota": {"Value": "many"}}, [], overrides) != []
    assert diff_bodies({"Quota": {"Value": 5.0}}, {"Quota": {"Value": True}}, [], overrides) != []
    assert diff_bodies({"Quota": {"Value": 5.0}}, {"Quota": {}}, [], overrides) != []


def test_shape_number_rejects_a_boolean_despite_bool_being_an_int():
    """`isinstance(True, int)` is True in Python, so a naive numeric check would let a target return
    `true` where AWS returns a count.
    """
    assert _shape_validates("shape:number", True) is False
    assert _shape_validates("shape:number", False) is False


def test_shape_boolean_asserts_the_type_not_the_value():
    """It accepts either boolean, so it is the right policy ONLY where the value legitimately varies
    — a stable service fact should stay pinned instead.
    """
    overrides = [{"path": "$.Adjustable", "policy": "shape:boolean"}]
    assert diff_bodies({"Adjustable": True}, {"Adjustable": False}, [], overrides) == []
    assert diff_bodies({"Adjustable": True}, {"Adjustable": "true"}, [], overrides) != []
    assert diff_bodies({"Adjustable": True}, {"Adjustable": 1}, [], overrides) != []


def test_a_structural_policy_on_a_header_is_a_fixture_defect():
    overrides = [{"path": "$headers.etag", "policy": "shape:list"}]
    with pytest.raises(UnknownPolicy, match="does not apply to header"):
        diff_headers({"etag": "x"}, {"etag": "x"}, [], overrides)


_EXACT = {"$.Voices": "shape:array-unordered-exact"}


def _voices(*voices):
    return {"Voices": [dict(v) for v in voices]}


def test_unmatched_elements_are_named_by_identity():
    """A catalog diff a reader can act on: which voice is missing, extra, or wrong, and where."""
    expected = _voices(
        {"Id": "Joanna", "Engines": ["neural", "standard"]},
        {"Id": "Adriano", "Engines": ["neural"]},
    )
    actual = _voices({"Id": "Celine", "Engines": ["standard"]}, {"Id": "Joanna", "Engines": ["x"]})
    assert sorted(_diff(expected, actual, _EXACT)) == sorted(
        [
            ('$.Voices[Id="Adriano"]', "missing"),
            ('$.Voices[Id="Joanna"].Engines[0]', "value_mismatch"),
            ('$.Voices[Id="Joanna"].Engines[1]', "missing"),
            ('$.Voices[Id="Celine"]', "extra"),
        ]
    )


def test_identity_reporting_changes_no_verdict():
    """Pairing by identity is for the report only: what passed passes and what failed fails."""
    same = _voices({"Id": "A", "x": 1}, {"Id": "B", "x": 2})
    reordered = _voices({"Id": "B", "x": 2}, {"Id": "A", "x": 1})
    assert _diff(same, reordered, _EXACT) == []
    assert _diff(same, _voices({"Id": "A", "x": 9}, {"Id": "B", "x": 2}), _EXACT) != []


def test_without_an_identity_unmatched_elements_keep_their_index():
    diffs = _diff({"L": ["a", "b"]}, {"L": ["a"]}, {"$.L": "shape:array-unordered-exact"})
    assert diffs == [("$.L[1]", "missing")]


def test_value_at_resolves_identity_selectors():
    from fidelity_tests_runner.wire.diff import value_at

    body = {"Voices": [{"Id": "x.y:1", "Engines": ["a"]}, {"Id": 7, "Engines": ["b"]}]}
    assert value_at(body, '$.Voices[Id="x.y:1"].Engines[0]') == "a"
    assert value_at(body, "$.Voices[Id=7]") == {"Id": 7, "Engines": ["b"]}
    assert value_at(body, '$.Voices[Id="nope"]') is None
    assert value_at(body, "$.Voices[1].Engines") == ["b"]


def test_array_excludes_fails_on_a_listed_excluded_element():
    """A deleted resource still listed is the divergence; other elements are fine."""
    overrides = {"$.L": "shape:array-excludes"}
    diffs = _diff({"L": [{"Name": "gone"}]}, {"L": [{"Name": "x"}, {"Name": "gone"}]}, overrides)
    assert diffs == [("$.L[1]", "unexpected_present")]
    assert _diff({"L": [{"Name": "gone"}]}, {"L": [{"Name": "x"}]}, overrides) == []
    assert _diff({"L": [{"Name": "gone"}]}, {"L": []}, overrides) == []
    # An element matching two excluded ones is reported once.
    two = {"L": [{"Name": "gone"}, {"Name": "gone"}]}
    assert _diff(two, {"L": [{"Name": "gone"}]}, overrides) == [("$.L[0]", "unexpected_present")]


def test_array_excludes_passes_when_the_list_is_absent_and_needs_a_list_when_present():
    overrides = [{"path": "$.L", "policy": "shape:array-excludes"}]
    assert diff_bodies({"L": ["a"], "k": 1}, {"k": 1}, [], overrides) == []
    assert diff_bodies({"L": ["a"]}, {"L": "a"}, [], overrides) == [("$.L", "type_mismatch")]
    assert diff_bodies({"L": ["a"]}, {"L": None}, [], overrides) == []


def test_array_excludes_matches_by_value_in_shape_mode():
    overrides = [{"path": "$.L", "policy": 'shape:array-excludes:[{"Id": "gone"}]'}]
    kept = {"L": [{"Id": "kept"}]}
    assert diff_bodies({}, kept, [], overrides, shape_only=True) == []
    gone = {"L": [{"Id": "gone"}]}
    assert diff_bodies({}, gone, [], overrides, shape_only=True) == [
        ("$.L[0]", "unexpected_present")
    ]


def test_array_excludes_argument_is_the_denylist_and_needs_no_golden_list():
    """The argument's elements match by subset; the golden at the path is not needed or read."""
    policy = 'shape:array-excludes:[{"Id": "malformed"}]'
    overrides = [{"path": "$.Successful", "policy": policy}]
    failed = {"Failed": [{"Id": "malformed"}]}
    assert diff_bodies(failed, failed, [], overrides) == []
    assert diff_bodies(failed, {**failed, "Successful": []}, [], overrides) == []
    listed = {**failed, "Successful": [{"Id": "ok"}, {"Id": "malformed", "x": 1}]}
    assert diff_bodies(failed, listed, [], overrides) == [("$.Successful[1]", "unexpected_present")]
    captured = {**failed, "Successful": [{"Id": "ok"}]}
    assert diff_bodies(captured, listed, [], overrides) == [
        ("$.Successful[1]", "unexpected_present")
    ]
    assert diff_bodies(captured, failed, [], overrides) == []
    assert diff_bodies({}, {"Successful": "x"}, [], overrides) == [
        ("$.Successful", "type_mismatch")
    ]
    assert diff_bodies({}, listed, ["$.Successful"], overrides) == []


@pytest.mark.parametrize(
    "policy",
    [
        "shape:array-excludes:",
        "shape:array-excludes:[]",
        "shape:array-excludes:{}",
        'shape:array-excludes:[{"Id": ',
        'shape:array-excludes:{"Id": "x"}',
    ],
)
def test_a_malformed_array_excludes_argument_is_a_fixture_defect(policy):
    from fidelity_tests_runner.wire.diff import policy_defect

    assert "non-empty JSON array" in policy_defect("$.L", policy)
    with pytest.raises(UnknownPolicy):
        diff_bodies({"L": []}, {"L": []}, [], [{"path": "$.L", "policy": policy}])


@pytest.mark.parametrize(
    "elements",
    ["[{}]", "[null]", "[[]]", '[{"Id": null}]', '[{"Tags": []}]', '["a", null]', '[{"A": {}}]'],
)
def test_an_array_excludes_element_that_matches_anything_is_a_fixture_defect(elements):
    from fidelity_tests_runner.wire.diff import policy_defect

    assert "no null and no empty object or list" in policy_defect(
        "$.L", f"shape:array-excludes:{elements}"
    )


def test_array_excludes_argument_applies_where_the_golden_lacks_the_parent():
    overrides = [{"path": "$.A.B", "policy": 'shape:array-excludes:[{"Id": "gone"}]'}]
    listed = {"A": {"B": [{"Id": "kept"}, {"Id": "gone"}]}}
    assert diff_bodies({}, listed, [], overrides) == [("$.A.B[1]", "unexpected_present")]
    assert diff_bodies({"X": 1}, {"X": 1, "A": {"B": [{"Id": "kept"}]}}, [], overrides) == []
    assert diff_bodies({}, {"A": {}}, [], overrides) == []
    assert diff_bodies({}, listed, ["$.A"], overrides) == []


def test_array_excludes_applies_on_a_wildcard_path():
    argument = [{"path": "$.L[*].Tags", "policy": 'shape:array-excludes:[{"Key": "gone"}]'}]
    golden = {"L": [{"Id": "1"}]}
    actual = {"L": [{"Id": "1", "Tags": [{"Key": "kept"}, {"Key": "gone"}]}]}
    assert diff_bodies(golden, actual, [], argument) == [("$.L[0].Tags[1]", "unexpected_present")]
    assert diff_bodies({}, actual, [], argument) == [("$.L[0].Tags[1]", "unexpected_present")]
    bare = [{"path": "$.L[*].Tags", "policy": "shape:array-excludes"}]
    golden = {"L": [{"Id": "1", "Tags": [{"Key": "gone"}]}]}
    assert diff_bodies(golden, actual, [], bare) == [("$.L[0].Tags[1]", "unexpected_present")]
    assert diff_bodies(golden, {"L": [{"Id": "1"}]}, [], bare) == []


def test_array_excludes_argument_does_not_apply_to_a_header():
    from fidelity_tests_runner.wire.diff import policy_defect

    policy = 'shape:array-excludes:["a"]'
    assert "header" in policy_defect("$headers.x", policy)
    assert policy_defect("$.L", policy) is None
    with pytest.raises(UnknownPolicy):
        diff_headers({"x": "a"}, {"x": "a"}, [], [{"path": "$headers.x", "policy": policy}])


def test_pages_exact_policy_is_validated():
    from fidelity_tests_runner.wire.diff import pages_exact_steps, policy_defect

    assert pages_exact_steps("shape:pages-exact:3,4") == [3, 4]
    assert pages_exact_steps("shape:array-unordered") is None
    assert policy_defect("$.L", "shape:pages-exact:3") is None
    assert "earlier steps" in policy_defect("$.L", "shape:pages-exact:")
    assert "earlier steps" in policy_defect("$.L", "shape:pages-exact:a,0")
    assert "header" in policy_defect("$headers.x", "shape:pages-exact:1")


def test_pages_exact_on_a_joined_list_is_unordered_and_exact():
    overrides = {"$.L": "shape:pages-exact:1"}
    assert _diff({"L": ["a", "b"]}, {"L": ["b", "a"]}, overrides) == []
    assert [d[1] for d in _diff({"L": ["a", "b"]}, {"L": ["a", "a"]}, overrides)] == [
        "missing",
        "extra",
    ]


def test_epoch_ms_grades_a_body_number_by_its_literal():
    def created(raw: bytes):
        headers = {"content-type": "application/x-amz-json-1.0"}
        return parse_response_body(raw, headers)["Table"]["CreationDateTime"]

    aws = created(b'{"Table": {"CreationDateTime": 1785527501.123}}')
    emulator = created(b'{"Table": {"CreationDateTime": 1785527501.123456}}')
    exponent = created(b'{"Table": {"CreationDateTime": 1.785527501E9}}')
    assert _shape_validates("shape:timestamp-epoch-ms", aws) is True
    assert _shape_validates("shape:timestamp-epoch-ms", exponent) is True
    assert _shape_validates("shape:timestamp-epoch-ms", emulator) is False
    assert _shape_validates("shape:timestamp-epoch", emulator) is True
    assert json.dumps(aws) == "1785527501.123"  # still a float everywhere else
    for copied in (copy.deepcopy(emulator), pickle.loads(pickle.dumps(emulator))):
        assert copied == emulator and copied.literal == emulator.literal


@pytest.mark.parametrize(
    "expected,actual",
    [
        (
            '{"Version":"2012-10-17","Statement":[]}',
            '{\n  "Version" : "2012-10-17",\n  "Statement" : [ ]\n}',
        ),
        ('{"a":1,"b":[true,null]}', '{"b": [true, null], "a": 1}'),
        ("[1, 2]", "[1,2]"),
    ],
)
def test_a_json_document_string_is_graded_as_the_document(expected, actual):
    assert diff_bodies({"Policy": expected}, {"Policy": actual}, [], []) == []


@pytest.mark.parametrize(
    "expected,actual",
    [
        ('{"a":1}', '{"a": 1.0}'),
        ("[0.3]", "[0.30000000000000001]"),
        ("[1e400]", "[2e400]"),
        ('{"a":2}', '{"a": 1, "a": 2}'),
        ("[NaN]", "[NaN]  "),
        ('{"a":1}', '{"a": true}'),
        ('{"a":1}', '{"a": 1, "b": 2}'),
        ("[1, 2]", "[2, 1]"),
        ('{"a":1}', "%7B%22a%22%3A1%7D"),
        ('{"a":1', '{"a": 1'),
        ("1", "1.0"),
        ('"x"', ' "x"'),
    ],
)
def test_a_json_document_string_keeps_every_value_graded(expected, actual):
    assert diff_bodies({"Policy": expected}, {"Policy": actual}, [], []) == [
        ("$.Policy", "value_mismatch")
    ]


@pytest.mark.parametrize("depth", [500, 1000, 3000])
@pytest.mark.parametrize("opener,closer", [("[", "]"), ('{"a":', "}")])
def test_a_json_document_too_deep_to_compare_is_a_value_mismatch(depth, opener, closer):
    deep = opener * depth + "1" + closer * depth
    for shallow in ('{"a":1}', "[1]"):
        for expected, actual in ((shallow, deep), (deep, shallow)):
            assert diff_bodies({"Policy": expected}, {"Policy": actual}, [], []) == [
                ("$.Policy", "value_mismatch")
            ]


def test_a_json_document_policy_on_a_document_too_deep_to_parse_is_a_value_mismatch():
    deep = "[" * 20000 + "]" * 20000
    overrides = [{"path": "$.Policy", "policy": "shape:json-document"}]
    assert diff_bodies({"Policy": "[]"}, {"Policy": deep}, [], overrides) == [
        ("$.Policy", "value_mismatch")
    ]


def test_a_shallow_json_document_still_grades_by_value():
    nested = "[" * 50 + "1" + "]" * 50
    spaced = "[ " * 50 + "1" + " ]" * 50
    assert diff_bodies({"Policy": nested}, {"Policy": spaced}, [], []) == []
    assert diff_bodies({"Policy": nested}, {"Policy": spaced.replace("1", "2")}, [], []) == [
        ("$.Policy", "value_mismatch")
    ]


def test_a_json_document_string_in_shape_mode_and_under_a_policy_keeps_its_rule():
    overrides = [{"path": "$.Policy", "policy": 'shape:regex:^\\{"a":1\\}$'}]
    assert diff_bodies({"Policy": "x"}, {"Policy": '{"a": 1}'}, [], overrides) == [
        ("$.Policy", "value_mismatch")
    ]
    assert diff_bodies({"Policy": '{"a":1}'}, {"Policy": '{"a": 2}'}, [], [], shape_only=True) == []


_NONE: frozenset[str] = frozenset()


@pytest.mark.parametrize(
    ("field", "aws", "emulator"),
    [
        (
            "QueueUrl",
            "https://sqs.us-west-2.amazonaws.com/000000000000/orders",
            "http://127.0.0.1:4566/000000000000/orders",
        ),
        ("apiEndpoint", "wss://abc123.execute-api.us-west-2.amazonaws.com", "ws://localhost:4566"),
        ("DomainName", "d2sknh4b0ist8m.cloudfront.net", "127.0.0.1:4566"),
        ("Address", "mydb.cluster-abc.us-west-2.rds.amazonaws.com:5432", "localhost:5432"),
        ("PublicIp", "16.144.198.108", "10.0.0.7"),
        ("Host", "my-bucket.s3.us-west-2.amazonaws.com", "my-bucket.s3.localhost"),
        ("privateDnsName", "*.s3.us-west-2.amazonaws.com", "*.s3.localhost"),
        ("endpointDomain", "*.e-1.i-1.prod.verified-access.us-west-2.amazonaws.com", "localhost"),
        (
            "repositoryUri",
            "000000000000.dkr.ecr.us-west-2.amazonaws.com/orders",
            "127.0.0.1:4566/orders",
        ),
        ("repositoryUri", "public.ecr.aws/alias/orders", "localhost:4566/alias/orders"),
        (
            "cloneUrlSsh",
            "ssh://git-codecommit.us-west-2.amazonaws.com/v1/repos/orders",
            "ssh://localhost:4566/v1/repos/orders",
        ),
        (
            "location",
            "https://cloudfront.amazonaws.com/2020-05-31/distribution/E1",
            "http://localhost:4566/2020-05-31/distribution/E1",
        ),
        ("Endpoint", "https://rds.amazonaws.com", "http://localhost:4566"),
        ("TemplateUrl", "https://s3-us-west-2.amazonaws.com/b/k", "http://localhost/b/k"),
        ("defaultDomain", "d1.amplifyapp.com", "localhost:4566"),
        ("FullyQualifiedCNAME", "env.us-west-2.elasticbeanstalk.com", "localhost"),
        ("ServiceUrl", "abc.us-west-2.awsapprunner.com", "localhost:4566"),
        ("DnsName", "a1.awsglobalaccelerator.com", "127.0.0.1"),
    ],
)
def test_an_aws_endpoint_and_an_emulator_endpoint_grade_the_same(field, aws, emulator):
    assert mask_environment({field: aws}, _NONE, _NONE) == mask_environment(
        {field: emulator}, _NONE, _NONE
    )


@pytest.mark.parametrize(
    ("field", "aws", "emulator"),
    [
        ("Endpoint", "search-d-abc.us-west-2.es.amazonaws.com", "http://localhost:4510"),
        ("endpointAddress", "a1b2c3-ats.iot.us-west-2.amazonaws.com", "https://localhost:4566"),
    ],
)
def test_a_url_where_aws_publishes_a_bare_host_diverges(field, aws, emulator):
    """A published endpoint keeps AWS's shape, a port aside."""
    assert mask_environment({field: aws}, _NONE, _NONE) != mask_environment(
        {field: emulator}, _NONE, _NONE
    )
    assert mask_environment({field: aws}, _NONE, _NONE) == mask_environment(
        {field: emulator.partition("://")[2]}, _NONE, _NONE
    )


@pytest.mark.parametrize(
    ("expected", "actual"),
    [
        (
            "https://sqs.us-west-2.amazonaws.com/000000000000/orders",
            "http://127.0.0.1:4566/000000000000/refunds",
        ),
        ("https://abc.execute-api.us-west-2.amazonaws.com/prod", "http://localhost/prod?x=1"),
        ("https://sqs.us-west-2.amazonaws.com/q", "wss://localhost/q"),
        ("000000000000.dkr.ecr.us-west-2.amazonaws.com/orders", "localhost:4566/refunds"),
        ("ssh://git-codecommit.us-west-2.amazonaws.com/v1/repos/a", "https://localhost/v1/repos/a"),
        ("https://route53.amazonaws.com/2013-04-01/trafficpolicy/t/2", "http://localhost/t/2"),
    ],
)
def test_the_rest_of_a_url_is_still_graded(expected, actual):
    """Only host and port are environment; scheme family, path and query are behavior."""
    assert mask_environment(expected, _NONE, _NONE) != mask_environment(actual, _NONE, _NONE)


@pytest.mark.parametrize(
    "value",
    [
        "acm.amazonaws.com",
        "arn:aws:iam::000000000000:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRole",
        "10.0.0.0/16",
        "logs.2026.tar.gz",
        "ACTIVE",
        "Queue sqs.us-west-2.amazonaws.com does not exist",
        "https://www.facebook.com/v17.0/dialog/oauth",
        "http://acs.amazonaws.com/groups/s3/LogDelivery",
        "https://aws.amazon.com/legal",
        "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials.html",
        "aws.amazon.com/neuroncore",
        "lambda.amazonaws.com",
        "autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling",
        "/aws-service-role/autoscaling.amazonaws.com/",
        "cognito-identity.amazonaws.com:aud",
        "aws:RequestTag/team",
        "com.amazonaws.us-west-2.s3",
        "arn:aws:s3:::bucket/key.amazonaws.com/x",
        "s3://bucket/key",
        "2600:1f14::/56",
        "ResourceNotFoundException:http://iot.amazonaws.com/doc/2015-10-02/",
    ],
)
def test_invariants_are_left_as_they_are(value):
    """Principals, ARNs, CIDRs, file names, messages and non-endpoint URLs are not environment."""
    assert mask_environment(value, _NONE, _NONE) == value


@pytest.mark.parametrize(
    ("value", "masked"),
    [
        ("public.ecr.aws/alias/name", "{endpoint-host}/alias/name"),
        ("000000000000.dkr.ecr.us-west-2.amazonaws.com/r:1", "{endpoint-host}/r:1"),
        ("127.0.0.1:4566/r", "{endpoint-host}/r"),
        ("[::1]:4566/r", "{endpoint-host}/r"),
        (
            "ssh://git-codecommit.us-west-2.amazonaws.com/v1/repos/r",
            "ssh://{endpoint-host}/v1/repos/r",
        ),
        ("*.s3.us-west-2.amazonaws.com", "{endpoint-host}"),
        (
            "https://cloudfront.amazonaws.com/2020-05-31/d/E1",
            "http://{endpoint-host}/2020-05-31/d/E1",
        ),
    ],
)
def test_an_address_keeps_its_scheme_family_and_path(value, masked):
    assert mask_environment({"imageUri": value}, _NONE, _NONE) == {"imageUri": masked}


@pytest.mark.parametrize(
    "principal",
    [
        "lambda.amazonaws.com",
        "delivery.logs.amazonaws.com",
        "logs.us-west-2.amazonaws.com",
        "ops.apigateway.amazonaws.com",
        "replicator.lambda.amazonaws.com",
        "ec2.amazonaws.com.cn",
    ],
)
@pytest.mark.parametrize("field", ["Service", "GranteeServicePrincipal", "configuredBy", "member"])
def test_a_bare_amazonaws_name_outside_an_address_field_is_a_principal(principal, field):
    assert mask_environment({field: principal}, _NONE, _NONE) == {field: principal}


@pytest.mark.parametrize(
    ("field", "host"),
    [
        ("Address", "mydb.abc.us-west-2.rds.amazonaws.com"),
        ("Endpoint", "s3.amazonaws.com"),
        ("DNSName", "elb-1.us-west-2.elb.amazonaws.com"),
        ("Domain", "logs.us-west-2.amazonaws.com"),
    ],
)
def test_a_bare_amazonaws_name_under_an_address_field_is_an_address(field, host):
    assert mask_environment({field: host}, _NONE, _NONE) == {field: "{endpoint-host}"}


@pytest.mark.parametrize(
    ("field", "host"),
    [
        ("CloudFrontDistribution", "d1.cloudfront.net"),
        ("Service", "dynamodb.us-west-2.api.aws"),
        ("configuredBy", "main.d1.amplifyapp.com"),
        ("SubjectAlternativeNames", "*.s3.us-west-2.amazonaws.com"),
    ],
)
def test_a_bare_name_under_another_aws_domain_is_an_address_in_any_field(field, host):
    """Service principals live under amazonaws.com only, and none is a wildcard."""
    assert mask_environment({field: host}, _NONE, _NONE) == {field: "{endpoint-host}"}


@pytest.mark.parametrize(
    ("value", "masked"),
    [
        (
            "jdbc:redshift://c.abc.us-west-2.redshift.amazonaws.com:5439/dev",
            "jdbc:redshift://{endpoint-host}:{port}/dev",
        ),
        (
            "jdbc:sqlserver://d.abc.us-west-2.rds.amazonaws.com:1433;databaseName=x",
            "jdbc:sqlserver://{endpoint-host}:{port};databaseName=x",
        ),
        (
            "postgres://d.abc.us-west-2.rds.amazonaws.com:5432/db",
            "postgresql://{endpoint-host}:{port}/db",
        ),
        ("postgresql://localhost:4510/db", "postgresql://{endpoint-host}:{port}/db"),
        ("mysql://d.abc.us-west-2.rds.amazonaws.com/db", "mysql://{endpoint-host}/db"),
        (
            "mongodb://a.docdb.amazonaws.com:27017,b.docdb.amazonaws.com:27017/?replicaSet=rs0",
            "mongodb://{endpoint-host}:{port},{endpoint-host}:{port}/?replicaSet=rs0",
        ),
        ("mongodb+srv://c.docdb-elastic.amazonaws.com/db", "mongodb+srv://{endpoint-host}/db"),
        ("rediss://c.abc.cache.amazonaws.com:6379", "redis://{endpoint-host}:{port}"),
        ("tcp://b-1.c.kafka.us-west-2.amazonaws.com:9092", "tcp://{endpoint-host}:{port}"),
        ("https://cognito-identity.amazonaws.com", "http://{endpoint-host}"),
        (
            "b-1.c.kafka.us-west-2.amazonaws.com:9092,b-2.c.kafka.us-west-2.amazonaws.com:9092",
            "{endpoint-host},{endpoint-host}",
        ),
        ("boot-1.c.kafka-serverless.us-west-2.amazonaws.com:9098", "{endpoint-host}"),
        ("127.0.0.1:4566,[::1]:4567", "{endpoint-host},{endpoint-host}"),
        ("b-1.c.cloudfront.net,b-2.c.cloudfront.net", "{endpoint-host},{endpoint-host}"),
        ("*.s3.us-west-2.amazonaws.com,ns-1.awsdns-01.org", "{endpoint-host},{endpoint-host}"),
        ("b-1.c.kafka.amazonaws.com:9092,d1.amplifyapp.com/x", "{endpoint-host},{endpoint-host}/x"),
    ],
)
def test_a_connection_string_or_host_list_is_an_address(value, masked):
    assert mask_environment({"BootstrapBrokerString": value}, _NONE, _NONE) == {
        "BootstrapBrokerString": masked
    }


@pytest.mark.parametrize(
    "value",
    [
        "grpc://x.us-west-2.amazonaws.com:443",
        "jdbc:postgresql://db.example.com:5432/x",
        "mongodb+srv://cluster0.example.net/db",
        "b-1.c.kafka.us-west-2.amazonaws.com:9092,broker.example.com:9092",
        "b-1.c.kafka.us-west-2.amazonaws.com:9092,b-2.c.kafka.us-west-2.amazonaws.com",
        "cognito-identity.amazonaws.com:aud",
        "logs.amazonaws.com,events.amazonaws.com",
        "b-1.c.cloudfront.net,logs.us-west-2.amazonaws.com",
        "b-1.c.cloudfront.net,broker.example.com",
    ],
)
def test_a_non_endpoint_connection_string_or_mixed_list_stays_exact(value):
    assert mask_environment({"ConnectString": value}, _NONE, _NONE) == {"ConnectString": value}


def test_a_connection_string_grades_port_presence_and_scheme_family():
    aws = "jdbc:redshift://c.abc.us-west-2.redshift.amazonaws.com:5439/dev"
    assert mask_environment(aws, _NONE, _NONE) == mask_environment(
        "jdbc:redshift://localhost:4510/dev", _NONE, _NONE
    )
    assert mask_environment(aws, _NONE, _NONE) != mask_environment(
        "jdbc:redshift://localhost/dev", _NONE, _NONE
    )
    assert mask_environment(aws, _NONE, _NONE) != mask_environment(
        "jdbc:postgresql://localhost:4510/dev", _NONE, _NONE
    )


@pytest.mark.parametrize(
    ("field", "value", "masked"),
    [
        ("repositoryUri", "000000000000.dkr.ecr.us-west-2.amazonaws.com/r", "{endpoint-host}/r"),
        (
            "cloneUrlHttp",
            "git-codecommit.us-west-2.amazonaws.com/v1/repos/r",
            "{endpoint-host}/v1/repos/r",
        ),
        (
            "InferenceImage",
            "000000000000.dkr.ecr.us-west-2.amazonaws.com/r:1",
            "{endpoint-host}/r:1",
        ),
        ("Description", "localhost:4566/r", "{endpoint-host}/r"),
        ("Description", "public.ecr.aws/a/r", "{endpoint-host}/a/r"),
        ("Description", "autoscaling.amazonaws.com/AWSServiceRole", None),
        ("CustomSuffix", "000000000000.dkr.ecr.us-west-2.amazonaws.com/r", None),
        ("Ipv6CidrBlock", "2600:1f14::/56", None),
    ],
)
def test_an_amazonaws_host_and_path_is_an_address_only_under_an_address_field(field, value, masked):
    """Elsewhere ``<principal>/<role name>`` is a service-linked role path."""
    assert mask_environment({field: value}, _NONE, _NONE) == {field: masked or value}


def test_a_cidr_is_not_an_address_with_a_path():
    """An IP before a path is an address only with a port; ``10.0.0.0/16`` is a block."""
    assert mask_environment({"Endpoint": "10.0.0.0/16"}, _NONE, _NONE) == {
        "Endpoint": "10.0.0.0/16"
    }


def test_a_dotted_version_is_not_an_address():
    """``2.4.1.1`` parses as IPv4; only an address-like field makes a bare IP environment."""
    assert mask_environment({"KafkaVersion": "2.4.1.1"}, _NONE, _NONE) == {
        "KafkaVersion": "2.4.1.1"
    }


@pytest.mark.parametrize(
    "field",
    [
        "PrivateIpAddress",
        "ipv6_address",
        "IPv4Address",
        "PublicIPv4",
        "Ipv6Addresses",
        "DNSServer",
        "NtpServers",
        "hostAddr",
        "Endpoint",
        "ServiceUrl",
        "RedirectUris",
    ],
)
def test_an_address_field_masks_a_bare_ip(field):
    assert mask_environment({field: "10.0.0.1"}, _NONE, _NONE) == {field: "{endpoint-host}"}


@pytest.mark.parametrize("field", ["Description", "Recipient", "Multipart", "Relationship"])
def test_an_address_word_inside_another_word_is_not_an_address(field):
    assert mask_environment({field: "10.0.0.1"}, _NONE, _NONE) == {field: "10.0.0.1"}


@pytest.mark.parametrize(
    ("url", "masked"),
    [
        ("https://sqs.us-west-2.amazonaws.com/q", "http://{endpoint-host}/q"),
        ("http://localhost:4566/q", "http://{endpoint-host}/q"),
        ("wss://abc.execute-api.us-west-2.amazonaws.com/s", "ws://{endpoint-host}/s"),
        ("ws://localhost:4566/s", "ws://{endpoint-host}/s"),
    ],
)
def test_a_url_keeps_its_scheme_family(url, masked):
    assert mask_environment(url, _NONE, _NONE) == masked


@pytest.mark.parametrize(
    "body",
    [
        {"baseEndpointDnsNameSet": {"item": ["kafka-api.us-west-2.vpce.amazonaws.com"]}},
        {"baseEndpointDnsNameSet": {"item": "kafka-api.us-west-2.vpce.amazonaws.com"}},
        {"Endpoints": {"entry": [{"key": "ipv4", "value": "s3-accesspoint.amazonaws.com"}]}},
        {"dns": {"GRAPHQL": "abc.appsync-api.us-west-2.amazonaws.com"}},
        {"dns": {"REALTIME": "abc.appsync-realtime-api.us-west-2.amazonaws.com"}},
        {"CustomEndpoints": {"member": "c.cluster-custom-abc.us-west-2.neptune.amazonaws.com"}},
        {"NtpServers": {"member": ["10.0.0.1"]}},
    ],
)
def test_a_wrapped_value_is_classified_by_the_field_it_sits_under(body):
    """XML list members, map entries and capitalised map keys name no field of their own."""
    masked = mask_environment(body, _NONE, _NONE)
    assert masked != body
    assert "{endpoint-host}" in str(masked)


@pytest.mark.parametrize(
    "body",
    [
        {"Principal": {"Service": {"member": "logging.s3.amazonaws.com"}}},
        {"Tags": [{"Key": "Host", "Value": "logs.us-west-2.amazonaws.com"}]},
        {"Endpoint": {"Service": "logs.us-west-2.amazonaws.com"}},
        {"dns": {"Principal": "logs.us-west-2.amazonaws.com"}},
        {"Policy": {"GRAPHQL": "logs.us-west-2.amazonaws.com"}},
    ],
)
def test_a_principal_under_a_wrapper_or_a_named_field_stays_exact(body):
    assert mask_environment(body, _NONE, _NONE) == body


@pytest.mark.parametrize(
    ("value", "masked"),
    [
        ("amqps://b-1.mq.us-west-2.amazonaws.com:5671", "amqps://{endpoint-host}:{port}"),
        ("ssl://b-1.mq.us-west-2.amazonaws.com:61617", "ssl://{endpoint-host}:{port}"),
        ("stomp+ssl://b-1.mq.us-west-2.amazonaws.com:61614", "stomp+ssl://{endpoint-host}:{port}"),
        ("mqtt+ssl://b-1.mq.us-west-2.amazonaws.com:8883", "mqtt+ssl://{endpoint-host}:{port}"),
        ("wss+tls://b-1.mq.us-west-2.amazonaws.com:61619", "wss+tls://{endpoint-host}:{port}"),
        ("sftp://s-1.server.transfer.us-west-2.amazonaws.com", "sftp://{endpoint-host}"),
        ("sftp://localhost:2222", "sftp://{endpoint-host}"),
        (
            "mongodb://admin:pw@a.docdb.amazonaws.com:27017,b.docdb.amazonaws.com:27017/?tls=true",
            "mongodb://admin:pw@{endpoint-host}:{port},{endpoint-host}:{port}/?tls=true",
        ),
        ("https://user@abc.execute-api.us-west-2.amazonaws.com/p", "http://user@{endpoint-host}/p"),
        ("*.cloudfront.net", "{endpoint-host}"),
        ("*.amazonaws.com", "{endpoint-host}"),
        ("ns-107.awsdns-13.com", "{endpoint-host}"),
        ("ns-1536.awsdns-00.co.uk", "{endpoint-host}"),
        ("ns-512.awsdns-64.net", "{endpoint-host}"),
        ("ns-1024.awsdns-00.org", "{endpoint-host}"),
        ("dkim.amazonses.com", "{endpoint-host}"),
        ("https://abc.us-west-2.captcha-sdk.awswaf.com/abc/", "http://{endpoint-host}/abc/"),
    ],
)
def test_a_message_broker_sftp_userinfo_or_wildcard_address_is_masked(value, masked):
    assert mask_environment({"Description": value}, _NONE, _NONE) == {"Description": masked}


@pytest.mark.parametrize(
    "value",
    [
        "amqps://broker.example.com:5671",
        "stomp+ssl://broker.example.com:61614",
        "mongodb://admin:pw@db.example.com:27017/",
        "https://user@example.com/p",
        "http://user@acs.amazonaws.com/groups/s3/LogDelivery",
        "*.example.com",
        "cloudfront.net",
        "awsdns-13.com",
        "ns-1.awsdns-1.com",
        "ns-1.awsdns-13.io",
        "amazonses.com",
        "no-reply@verificationemail.amazonses.com",
        "*.s3.amazonaws.com:aud",
    ],
)
def test_a_non_endpoint_broker_userinfo_or_wildcard_stays_exact(value):
    assert mask_environment({"Description": value}, _NONE, _NONE) == {"Description": value}


def test_the_mongodb_userinfo_is_graded():
    aws = "mongodb://admin@a.docdb.amazonaws.com:27017/"
    assert mask_environment(aws, _NONE, _NONE) == mask_environment(
        "mongodb://admin@localhost:4510/", _NONE, _NONE
    )
    assert mask_environment(aws, _NONE, _NONE) != mask_environment(
        "mongodb://root@localhost:4510/", _NONE, _NONE
    )


@pytest.mark.parametrize(
    ("path", "value", "address"),
    [
        ("$.DBInstance.Endpoint.Address", "d.abc.us-west-2.rds.amazonaws.com", True),
        ("$.serviceDetailSet.item.baseEndpointDnsNameSet.item[0]", "s.vpce.amazonaws.com", True),
        ("$.Statement[0].Principal.Service", "logging.s3.amazonaws.com", False),
        ("$.Description", "https://sqs.us-west-2.amazonaws.com/q", True),
        ("$.Description", "lambda.amazonaws.com", False),
    ],
)
def test_is_address_classifies_by_the_path_and_the_value(path, value, address):
    assert is_address(path, value) is address


def test_each_endpoint_domain_is_a_pattern_a_host_under_it_matches():
    for domain, host in zip(
        ENDPOINT_DOMAINS,
        [
            "s3.amazonaws.com.cn",
            "x.on.aws",
            "d1.cloudfront.net",
            "d-1.awsapps.com",
            "p.auth.us-west-2.amazoncognito.com",
            "d1.amplifyapp.com",
            "e.us-west-2.elasticbeanstalk.com",
            "a.us-west-2.awsapprunner.com",
            "a1.awsglobalaccelerator.com",
            "dkim.amazonses.com",
            "a.captcha-sdk.awswaf.com",
            "ns-1.awsdns-01.co.uk",
        ],
        strict=True,
    ):
        assert re.fullmatch(rf"[a-z0-9.-]+\.(?:{domain})", host), domain
        assert is_address("$.Endpoint", host), domain


def test_a_value_the_fixture_sent_is_graded_exactly():
    sent = frozenset({"https://example.com/backend"})
    assert mask_environment("https://abc.execute-api.us-west-2.amazonaws.com/x", sent, _NONE) == (
        mask_environment("https://abc.execute-api.us-west-2.amazonaws.com/x", _NONE, _NONE)
    ), "an endpoint the wire fidelity test did not send is masked"
    echoed = frozenset({"https://abc.execute-api.us-west-2.amazonaws.com/x"})
    assert mask_environment("https://abc.execute-api.us-west-2.amazonaws.com/x", echoed, _NONE) == (
        "https://abc.execute-api.us-west-2.amazonaws.com/x"
    )


def test_a_value_sent_inside_a_request_string_is_graded_exactly():
    """An OpenAPI or XML request body is one string; an endpoint inside it is still sent."""
    uri = "https://abc.execute-api.us-west-2.amazonaws.com/prod"
    sent = frozenset({f'{{"x-amazon-apigateway-integration": {{"uri": "{uri}"}}}}'})
    assert mask_environment(uri, _NONE, _NONE) != uri
    assert mask_environment(uri, sent, _NONE) == uri


def test_a_path_with_its_own_policy_is_left_to_that_policy():
    body = {"QueueUrl": "https://sqs.us-west-2.amazonaws.com/q"}
    masked = mask_environment(body, _NONE, environment_exempt(["$.QueueUrl"]))
    assert masked == body


def test_an_override_exempts_every_index_of_an_array_path():
    """Identity matching pairs elements across indices, so the exemption must not depend on one."""
    body = {
        "L": [
            {"Url": "https://sqs.us-west-2.amazonaws.com/a"},
            {"Url": "https://sqs.us-west-2.amazonaws.com/b"},
        ]
    }
    assert mask_environment(body, _NONE, environment_exempt(["$.L[0].Url"])) == body


class _Caller:
    def __init__(self, body, headers=None):
        self._r = StepResponse(200, body, headers or {}, None)

    def fire(self, service, step, body):
        return self._r


def _doc(golden_body, *, request_body=None, golden_headers=None):
    output = {"status": 200, "body": golden_body}
    if golden_headers:
        output["headers"] = golden_headers
    return {
        "id": "env-masking",
        "bindings": [{"kind": "env", "name": "account"}],
        "phases": [{"name": "task"}],
        "steps": [
            {
                "index": 1,
                "phase": "task",
                "service": "sqs",
                "operation": "CreateQueue",
                "input": {"method": "POST", "path": "/", "headers": {}, "body": request_body or {}},
                "output": output,
                "match": {"mode": "golden"},
            }
        ],
    }


def _replay(doc, actual_body, actual_headers=None):
    return replay_fixture(doc, _Caller(actual_body, actual_headers), "000000000000", "us-west-2")[0]


def test_a_queue_url_on_another_host_passes():
    doc = _doc({"QueueUrl": "https://sqs.us-west-2.amazonaws.com/{{account}}/orders"})
    v = _replay(doc, {"QueueUrl": "http://127.0.0.1:4566/000000000000/orders"})
    assert v.passed, v.diffs


def test_a_queue_url_naming_another_queue_still_fails():
    doc = _doc({"QueueUrl": "https://sqs.us-west-2.amazonaws.com/{{account}}/orders"})
    v = _replay(doc, {"QueueUrl": "http://127.0.0.1:4566/000000000000/refunds"})
    assert not v.passed
    assert v.diffs == [("$.QueueUrl", "value_mismatch")]
    assert v.diff_details[0]["expected"].startswith("https://sqs.us-west-2.amazonaws.com/")


def test_an_echoed_endpoint_must_come_back_exactly():
    uri = "https://abc.execute-api.us-west-2.amazonaws.com/backend"
    doc = _doc({"integrationUri": uri}, request_body={"integrationUri": uri})
    v = _replay(
        doc, {"integrationUri": "https://other.execute-api.us-west-2.amazonaws.com/backend"}
    )
    assert not v.passed
    assert _replay(doc, {"integrationUri": uri}).passed


def test_a_location_header_on_another_host_passes():
    doc = _doc({}, golden_headers={"Location": "https://bucket.s3.us-west-2.amazonaws.com/k"})
    v = _replay(doc, {}, {"location": "http://localhost:4566/k"})
    assert v.passed, v.diffs


def _absent(*paths: str) -> list[dict]:
    return [{"path": p, "policy": "expect_absent"} for p in paths]


def test_a_present_key_the_golden_lacks_diverges():
    assert diff_bodies({"b": 1}, {"a": "x", "b": 1}, [], _absent("$.a")) == [
        ("$.a", "unexpected_present")
    ]


def test_an_absent_key_the_golden_lacks_passes():
    assert diff_bodies({"b": 1}, {"b": 1}, [], _absent("$.a")) == []


def test_a_null_key_the_golden_lacks_passes():
    """An SDK reads a JSON ``null`` member as absent."""
    assert diff_bodies({"b": 1}, {"a": None, "b": 1}, [], _absent("$.a")) == []


def test_a_nested_key_under_a_parent_the_golden_lacks_diverges():
    golden = {"ContactInformation": {"FullName": "n"}}
    actual = {"ContactInformation": {"FullName": "n", "CompanyName": "c"}}
    overrides = _absent("$.ContactInformation.CompanyName")
    assert diff_bodies(golden, actual, [], overrides) == [
        ("$.ContactInformation.CompanyName", "unexpected_present")
    ]
    assert diff_bodies({}, {"A": {"B": {"C": 1}}}, [], _absent("$.A.B.C")) == [
        ("$.A.B.C", "unexpected_present")
    ]
    assert diff_bodies({}, {"A": {"B": {}}}, [], _absent("$.A.B.C")) == []


def test_an_array_element_key_diverges():
    golden = {"L": [{"Id": "1"}, {"Id": "2"}]}
    actual = {"L": [{"Id": "1"}, {"Id": "2", "X": 1}]}
    assert diff_bodies(golden, actual, [], _absent("$.L[1].X")) == [
        ("$.L[1].X", "unexpected_present")
    ]
    assert diff_bodies(golden, actual, [], _absent("$.L[0].X")) == []


def test_an_element_paired_by_identity_is_graded_at_its_golden_index():
    """Paths name golden indices, so an element paired by identity is graded where it pairs."""
    golden = {"L": [{"Id": "1"}, {"Id": "2"}]}
    actual = {"L": [{"Id": "2", "X": 1}, {"Id": "1"}]}
    assert diff_bodies(golden, actual, [], _absent("$.L[1].X")) == [
        ("$.L[1].X", "unexpected_present")
    ]
    assert diff_bodies(golden, actual, [], _absent("$.L[0].X")) == []


def test_a_wildcard_index_grades_every_element():
    actual = {"L": [{"Id": "1"}, {"Id": "2", "X": 1}]}
    assert diff_bodies({}, actual, [], _absent("$.L[*].X")) == [("$.L[1].X", "unexpected_present")]
    golden = {"L": [{"Id": "1"}, {"Id": "2"}]}
    assert diff_bodies(golden, actual, [], _absent("$.L[*].X")) == [
        ("$.L[1].X", "unexpected_present")
    ]


def test_shape_mode_grades_an_element_key():
    golden = {"L": [{"Id": "1"}]}
    actual = {"L": [{"Id": "2", "X": 1}]}
    assert diff_bodies(golden, actual, [], _absent("$.L[0].X"), shape_only=True) == [
        ("$.L[0].X", "unexpected_present")
    ]


def test_a_path_that_exists_nowhere_passes():
    assert diff_bodies({"b": 1}, {"b": 1}, [], _absent("$.no.such[3].path")) == []


def test_an_ignored_path_is_not_graded():
    assert diff_bodies({}, {"a": 1}, ["$.a"], _absent("$.a")) == []


@pytest.mark.parametrize("golden_value", [None, "recorded", []])
def test_a_key_in_the_golden_is_graded_as_before(golden_value):
    golden = {"a": golden_value, "b": 1}
    assert diff_bodies(golden, {"b": 1}, [], _absent("$.a")) == []
    assert diff_bodies(golden, {"a": "x", "b": 1}, [], _absent("$.a")) == [
        ("$.a", "unexpected_present")
    ]


@pytest.mark.parametrize("golden_value", [None, "recorded", []])
def test_a_null_actual_passes_whatever_the_golden_carries(golden_value):
    """An SDK reads a JSON ``null`` member as absent, so null passes as an absent key does."""
    golden = {"a": golden_value, "b": 1}
    assert diff_bodies(golden, {"a": None, "b": 1}, [], _absent("$.a")) == []


def test_diff_actual_only_grades_a_body_with_no_golden():
    assert diff_actual_only({"a": 1}, [], _absent("$.a")) == [("$.a", "unexpected_present")]
    assert diff_actual_only({"b": 1}, [], _absent("$.a")) == []
    assert diff_actual_only("text", [], _absent("$.a")) == []


def _step(golden_body) -> dict:
    output = {"status": 200} if golden_body is None else {"status": 200, "body": golden_body}
    return {
        "index": 1,
        "phase": "task",
        "service": "account",
        "operation": "GetContactInformation",
        "input": {"method": "POST", "path": "/", "headers": {}, "body": {}},
        "output": output,
        "match": {"mode": "golden", "overrides": _absent("$.ContactInformation.CompanyName")},
    }


class _Caller_absent:
    def __init__(self, body):
        self.body = body

    def fire(self, service, step, body):
        return StepResponse(200, self.body, {}, None)


@pytest.mark.parametrize("golden", [None, {"ContactInformation": {"FullName": "n"}}])
def test_a_replayed_step_fails_on_a_key_the_golden_lacks(golden):
    present = {"ContactInformation": {"FullName": "n", "CompanyName": "c"}}
    v = _run_step(_step(golden), "task", _Caller_absent(present), {}, {})
    assert v.passed is False
    assert v.diffs == [("$.ContactInformation.CompanyName", "unexpected_present")]
    ok = _run_step(
        _step(golden), "task", _Caller_absent({"ContactInformation": {"FullName": "n"}}), {}, {}
    )
    assert ok.passed is True and ok.diffs == []


def _headers_step(*, phase="task", mode="golden", headers=None, overrides=(), **extra) -> dict:
    output = {"status": 204}
    if headers is not None:
        output["headers"] = headers
    return {
        "index": 1,
        "phase": phase,
        "service": "s3",
        "operation": "DeleteObject",
        "input": {"method": "DELETE", "path": "/b/k", "headers": {}},
        "output": output,
        "match": {"mode": mode, "overrides": list(overrides)},
        **extra,
    }


class _HeaderCaller:
    def __init__(self, headers, status=204, body=None):
        self.headers, self.status, self.body = headers, status, body

    def fire(self, service, step, body):
        return StepResponse(self.status, self.body, self.headers, None)


def test_a_header_the_answer_carries_diverges():
    overrides = _absent("$headers.content-type")
    assert diff_headers({}, {"content-type": "application/xml"}, [], overrides) == [
        ("$headers.content-type", "unexpected_present")
    ]
    assert diff_headers({}, {"content-type": ""}, [], overrides) == [
        ("$headers.content-type", "unexpected_present")
    ]
    assert diff_headers({}, {"etag": "x"}, [], overrides) == []


def test_a_header_name_matches_in_any_case():
    assert diff_headers({}, {"content-type": "a"}, [], _absent("$headers.Content-Type")) == [
        ("$headers.content-type", "unexpected_present")
    ]


def test_a_golden_header_expected_absent_is_graded_on_the_actual_alone():
    overrides = _absent("$headers.x-amzn-errortype")
    golden = {"x-amzn-errortype": "NoSuchKey"}
    assert diff_headers(golden, {}, [], overrides) == []
    assert diff_headers(golden, {"x-amzn-errortype": "NoSuchKey"}, [], overrides) == [
        ("$headers.x-amzn-errortype", "unexpected_present")
    ]


def test_a_prefix_names_every_header_starting_with_it():
    actual = {"x-amzn-errortype": "E", "x-amzn-requestid": "r", "x-amz-request-id": "q"}
    assert diff_headers({}, actual, [], _absent("$headers.x-amzn-*")) == [
        ("$headers.x-amzn-errortype", "unexpected_present"),
        ("$headers.x-amzn-requestid", "unexpected_present"),
    ]
    assert diff_headers({}, {"x-amz-request-id": "q"}, [], _absent("$headers.x-amzn-*")) == []


def test_a_headers_own_policy_or_ignore_takes_precedence_over_a_prefix():
    actual = {"x-amzn-errortype": "E", "x-amzn-requestid": "r"}
    overrides = [
        *_absent("$headers.x-amzn-*"),
        {"path": "$headers.x-amzn-errortype", "policy": "shape:regex:^E$"},
    ]
    golden = {"x-amzn-errortype": "E"}
    assert diff_headers(golden, actual, ["$headers.x-amzn-requestid"], overrides) == []
    assert diff_headers(golden, actual, [], overrides) == [
        ("$headers.x-amzn-requestid", "unexpected_present")
    ]


def test_header_paths_a_policy_cannot_take_are_fixture_defects():
    from fidelity_tests_runner.wire.diff import policy_defect

    assert policy_defect("$headers.x", "expect_absent") is None
    assert policy_defect("$headers.x-amzn-*", "expect_absent") is None
    for path in ("$headers.*", "$headers.x*y", "$headers.x**"):
        assert "header path" in policy_defect(path, "expect_absent")
    # Under any other policy a `*` is part of a literal header name.
    assert policy_defect("$headers.x-amzn-*", "shape:regex:^.+$") is None
    assert policy_defect("$headers.x-*", "ignore") is None
    assert "does not apply to header" in policy_defect("$headers.x", "shape:list")
    with pytest.raises(UnknownPolicy):
        diff_headers({"x": "a"}, {"x": "a"}, [], [{"path": "$headers.x", "policy": "shape:list"}])


@pytest.mark.parametrize("mode", ["golden", "shape", "status-only"])
@pytest.mark.parametrize("headers", [None, {"x-amz-version-id": "v"}])
def test_a_replayed_step_grades_header_absence_in_every_mode(mode, headers):
    step = _headers_step(mode=mode, headers=headers, overrides=_absent("$headers.content-type"))
    sent = {"content-type": "application/xml", "x-amz-version-id": "v"}
    v = _run_step(step, "task", _HeaderCaller(sent), {}, {})
    assert v.passed is False
    assert v.diffs == [("$headers.content-type", "unexpected_present")]
    assert v.diff_details[0]["actual"] == "application/xml"
    ok = _run_step(step, "task", _HeaderCaller({"x-amz-version-id": "v"}), {}, {})
    assert ok.passed is True and ok.diffs == []


def test_header_absence_outside_a_graded_phase_is_not_graded():
    step = _headers_step(phase="setup", overrides=_absent("$headers.content-type"))
    v = _run_step(step, "setup", _HeaderCaller({"content-type": "application/xml"}), {}, {})
    assert v.passed is True and v.diffs == []
    step = _headers_step(phase="setup", grade_body=True, overrides=_absent("$headers.content-type"))
    v = _run_step(step, "setup", _HeaderCaller({"content-type": "application/xml"}), {}, {})
    assert v.diffs == [("$headers.content-type", "unexpected_present")]


def test_a_step_without_header_absence_grades_its_header_values():
    """A body ``expect_absent`` grades no header; golden header values grade by value."""
    step = _headers_step(headers={"x-amz-version-id": "v"}, overrides=_absent("$.a"))
    sent = {"x-amz-version-id": "other", "content-type": "application/xml"}
    v = _run_step(step, "task", _HeaderCaller(sent), {}, {})
    assert v.diffs == [("$headers.x-amz-version-id", "value_mismatch")]


def test_a_prefix_grades_a_golden_header_as_absent_not_by_value():
    golden = {"x-amzn-requestid": "a"}
    assert diff_headers(golden, {"x-amzn-requestid": "b"}, [], _absent("$headers.x-amzn-*")) == [
        ("$headers.x-amzn-requestid", "unexpected_present")
    ]


def test_a_headers_own_policy_in_another_case_still_takes_precedence():
    """A prefix never leaves a header graded by nothing, whatever case its own override uses."""
    overrides = [
        *_absent("$headers.x-amzn-*"),
        {"path": "$headers.x-amzn-errortype", "policy": "shape:regex:^E$"},
    ]
    golden = {"X-Amzn-ErrorType": "E"}
    assert diff_headers(golden, {"x-amzn-errortype": "WRONG"}, [], overrides) == [
        ("$headers.X-Amzn-ErrorType", "value_mismatch")
    ]
    assert diff_headers(golden, {"x-amzn-errortype": "E"}, ["$headers.X-AMZN-*"], overrides) == []


def test_a_body_and_a_header_expected_absent_grade_together():
    step = _headers_step(overrides=_absent("$.Error", "$headers.content-type"))
    step["output"]["status"] = 200
    caller = _HeaderCaller({"content-type": "application/xml"}, 200, {"Error": {"Code": "E"}})
    v = _run_step(step, "task", caller, {}, {})
    assert sorted(v.diffs) == [
        ("$.Error", "unexpected_present"),
        ("$headers.content-type", "unexpected_present"),
    ]


def test_a_transport_error_grades_no_header_absence():
    class _Lost:
        def fire(self, service, step, body):
            return StepResponse(None, None, {}, "ConnectionClosedError")

    for mode in ("golden", "status-only"):
        step = _headers_step(mode=mode, overrides=_absent("$headers.content-type"))
        v = _run_step(step, "task", _Lost(), {}, {})
        assert v.passed is False and v.diffs == []


def test_a_teardown_step_grades_header_absence_only_with_grade_body():
    for grade_body, diffs in (
        (False, []),
        (True, [("$headers.content-type", "unexpected_present")]),
    ):
        step = _headers_step(
            phase="teardown", grade_body=grade_body, overrides=_absent("$headers.content-type")
        )
        v = _run_step(step, "teardown", _HeaderCaller({"content-type": "application/xml"}), {}, {})
        assert v.diffs == diffs


def test_an_ignore_entry_takes_precedence_over_an_exact_header_absence():
    assert diff_headers({}, {"foo": "1"}, ["$headers.FOO"], _absent("$headers.foo")) == []


def test_an_ignore_in_another_case_than_an_exact_absence_grades_nothing():
    golden = {"content-type": "application/xml"}
    overrides = _absent("$headers.content-type")
    actual = {"content-type": "application/xml"}
    assert diff_headers(golden, actual, ["$headers.Content-Type"], overrides) == []


@pytest.mark.parametrize(
    "golden,actual",
    [
        ("com.amazonaws.dynamodb.v20120810#ResourceNotFoundException", "ResourceNotFoundException"),
        ("ResourceNotFoundException", "com.amazonaws.dynamodb#ResourceNotFoundException"),
        ("ValidationException:http://errors.example.com/", "ValidationException"),
        ("http://errors.example.com/coral/x#ValidationException:a", "ValidationException"),
    ],
)
def test_a_body_type_naming_the_same_code_does_not_diverge(golden, actual):
    assert diff_bodies({"__type": golden}, {"__type": actual}, [], []) == []


@pytest.mark.parametrize(
    "golden,actual",
    [
        ("com.amazonaws.dynamodb#ResourceNotFoundException", "ValidationException"),
        ("ResourceNotFoundException", "com.amazonaws.x#ResourceInUseException"),
        ("com.amazonaws.x#", "com.amazonaws.y#"),
    ],
)
def test_a_body_type_naming_another_code_still_diverges(golden, actual):
    assert diff_bodies({"__type": golden}, {"__type": actual}, [], []) == [
        ("$.__type", "value_mismatch")
    ]


@pytest.mark.parametrize(
    "actual",
    [
        {"events": [{"id": 1}]},
        {"events": [{"__type": "com.example#OtherEvent", "id": 1}]},
        {"events": [{"__type": "HistoryEvent", "id": 1}]},
    ],
)
def test_a_nested_type_hint_is_neither_required_nor_compared(actual):
    golden = {"events": [{"__type": "com.amazonaws.swf.base.model#HistoryEvent", "id": 1}]}
    assert diff_bodies(golden, actual, [], []) == []


_HINTED = {"Keys": [{"__type": "com.amazonaws.x#KeySummary", "KeyArn": "k1"}]}


@pytest.mark.parametrize(
    "policy", ["shape:array-unordered", "shape:array-unordered-exact", "shape:non-empty-list"]
)
def test_a_nested_type_hint_is_not_required_inside_a_list_policy(policy):
    actual = {"Keys": [{"KeyArn": "k1"}]}
    assert diff_bodies(_HINTED, actual, [], [{"path": "$.Keys", "policy": policy}]) == []


def test_a_nested_type_hint_is_not_required_in_shape_mode():
    assert diff_bodies(_HINTED, {"Keys": [{"KeyArn": "k2"}]}, [], [], shape_only=True) == []


def test_a_denylist_matches_an_element_without_its_type_hint():
    overrides = [{"path": "$.Keys", "policy": "shape:array-excludes"}]
    assert diff_bodies(_HINTED, {"Keys": [{"KeyArn": "k1"}]}, [], overrides) == [
        ("$.Keys[0]", "unexpected_present")
    ]


def test_a_nested_type_that_is_not_a_type_hint_is_still_graded():
    golden = {"Item": {"__type": {"S": "a#X"}}, "Tags": {"__type": "plain"}, "M": {"__type": "a#B"}}
    actual = {"Item": {"__type": {"S": "X"}}, "Tags": {}, "M": {}}
    assert diff_bodies(golden, actual, [], []) == [
        ("$.Item.__type.S", "value_mismatch"),
        ("$.Tags.__type", "missing"),
        ("$.M.__type", "missing"),
    ]


def test_a_missing_top_level_type_still_diverges():
    golden = {"__type": "com.example#ValidationException", "message": "m"}
    actual = {"message": "m"}
    assert diff_bodies(golden, actual, [], []) == [("$.__type", "missing")]


def test_an_absent_continuation_token_matches_an_empty_one():
    golden = {"NextMarker": "", "WebACLs": []}
    assert diff_bodies(golden, {"WebACLs": []}, [], [], page_tokens=frozenset({"NextMarker"})) == []


def test_only_the_operations_token_and_only_an_empty_one_may_be_absent():
    tokens = frozenset({"NextMarker"})
    actual = {"Items": []}
    assert diff_bodies({"Name": "", **actual}, actual, [], [], page_tokens=tokens) == [
        ("$.Name", "missing")
    ]
    assert diff_bodies({"NextMarker": "abc", **actual}, actual, [], [], page_tokens=tokens) == [
        ("$.NextMarker", "missing")
    ]
    assert diff_bodies({"NextMarker": "", **actual}, actual, [], []) == [
        ("$.NextMarker", "missing")
    ]


def test_a_token_name_deeper_in_the_body_is_not_the_token():
    golden, actual = {"Result": {"NextMarker": ""}, "X": 1}, {"Result": {}, "X": 1}
    assert diff_bodies(golden, actual, [], [], page_tokens=frozenset({"NextMarker"})) == [
        ("$.Result.NextMarker", "missing")
    ]
    assert diff_bodies(golden, actual, [], [], page_tokens=frozenset({"Result.NextMarker"})) == []


def _step_invisible(service, operation):
    return {"service": service, "operation": operation, "input": {"path": "/", "headers": {}}}


def test_page_tokens_come_from_botocores_paginator_model():
    assert page_token_names(_step_invisible("wafv2", "ListWebACLs")) == frozenset()  # not paginated
    assert page_token_names(_step_invisible("sqs", "ListQueues")) == frozenset({"NextToken"})
    assert page_token_names(_step_invisible("s3", "ListObjects")) == frozenset({"NextMarker"})
    assert page_token_names(_step_invisible("sqs", "SendMessage")) == frozenset()


@pytest.mark.parametrize(
    "golden,actual,diverges",
    [
        ("text/xml", "application/xml", False),
        ("application/xml;charset=UTF-8", "text/xml; charset=utf-8", False),
        ("text/xml", "application/json", True),
        ("application/xml;charset=UTF-8", "text/xml", True),
    ],
)
def test_the_two_xml_media_types_are_one(golden, actual, diverges):
    diffs = diff_headers({"content-type": golden}, {"content-type": actual}, [], [])
    assert bool(diffs) is diverges


@pytest.mark.parametrize("golden_key,actual_key", [("Message", "message"), ("message", "Message")])
def test_the_error_message_key_case_is_invisible_on_a_json_error(golden_key, actual_key):
    """botocore's JSON and REST-JSON parsers read ``message``, else ``Message``."""
    golden = {"__type": "ResourceNotFoundException", golden_key: "Domain not found"}
    actual = {"__type": "ResourceNotFoundException", actual_key: "Domain not found"}
    assert diff_bodies(golden, actual, [], [], message_case_free=True) == []
    assert diff_bodies(golden, actual, [], []) == [(f"$.{golden_key}", "missing")]


def test_a_message_under_the_other_key_case_is_graded_on_its_text():
    golden, actual = {"Message": "Domain not found"}, {"message": "Unknown domain"}
    assert diff_bodies(golden, actual, [], [], message_case_free=True) == [
        ("$.Message", "value_mismatch")
    ]
    regex = [{"path": "$.Message", "policy": "shape:regex:^Domain .+$"}]
    assert diff_bodies(golden, {"message": "Domain x"}, [], regex, message_case_free=True) == []
    assert diff_bodies(golden, actual, [], regex, message_case_free=True) == [
        ("$.Message", "value_mismatch")
    ]


def test_only_the_top_level_message_key_case_is_invisible():
    golden = {"Error": {"Message": "m"}, "Item": {"Message": "m"}, "Message": "m"}
    actual = {"Error": {"message": "m"}, "Item": {"message": "m"}}
    assert diff_bodies(golden, actual, [], [], message_case_free=True) == [
        ("$.Error.Message", "missing"),
        ("$.Item.Message", "missing"),
        ("$.Message", "missing"),
    ]
    both = {"Message": "m"}
    assert diff_bodies(both, {"Message": "x", "message": "m"}, [], [], message_case_free=True) == [
        ("$.Message", "value_mismatch")
    ]


def _error_step(service, operation, headers=None):
    step = _step_invisible(service, operation)
    step["input"]["headers"] = headers or {}
    return step


@pytest.mark.parametrize(
    "service,operation,code,key,free",
    [
        ("sqs", "GetQueueUrl", "QueueDoesNotExist", "Message", True),  # the shape models message
        ("dynamodb", "GetItem", "ResourceNotFoundException", "message", False),
        ("dynamodb", "GetItem", "NoSuchCode", "message", True),  # no shape, no modeled member
        ("lambda", "GetFunction", "ResourceNotFoundException", "Message", False),
        ("lambda", "GetFunction", "ResourceNotFoundException", "message", True),
        ("s3", "GetObject", "NoSuchKey", "Message", False),  # not JSON
        (
            "comprehendmedical",
            "DescribePHIDetectionJob",
            "Nope",
            "Message",
            True,
        ),  # json listed 2nd
    ],
)
def test_the_message_case_is_free_unless_the_error_shape_models_the_golden_key(
    service, operation, code, key, free
):
    """botocore also parses an error body into the code's shape, by exact member name."""
    golden = {"__type": code, key: "m"}
    assert message_case_free(_error_step(service, operation), golden, {}, {}, {}) is free


def test_the_answers_code_and_a_form_also_decide():
    step = _error_step("dynamodb", "GetItem")
    golden = {"__type": "NoSuchCode", "message": "m"}
    named = {"x-amzn-ErrorType": "ResourceNotFoundException:http://internal/"}
    assert not message_case_free(step, golden, {}, {}, named)
    assert not message_case_free(step, golden, {}, {"__type": "ResourceNotFoundException"}, {})
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    sqs = {"__type": "QueueDoesNotExist", "Message": "m"}
    assert not message_case_free(_error_step("sqs", "GetQueueUrl", form), sqs, {}, {}, {})


_A, _B = {"Arn": "arn:a"}, {"Arn": "arn:b"}


_LIST = "$.R.List"


def _diff_xml(golden, actual, policy, path=f"{_LIST}.member", xml=True):
    return diff_bodies(
        {"R": {"List": golden}},
        {"R": {"List": actual}},
        [],
        [{"path": path, "policy": policy}],
        xml=xml,
    )


@pytest.mark.parametrize("policy", ["shape:array-unordered", "shape:array-unordered-exact"])
def test_a_single_member_is_a_list_of_one(policy):
    assert _diff_xml({"member": [_A]}, {"member": _A}, policy) == []
    assert _diff_xml({"member": [_A]}, {"member": _A}, policy, path=_LIST) == []
    assert _diff_xml({"member": _A}, {"member": [_A]}, policy) == []
    missing = (f'{_LIST}.member[Arn="arn:a"]', "missing")
    assert missing in _diff_xml({"member": [_A]}, {"member": _B}, policy)


def test_an_item_outside_a_member_wrapper_is_a_list_of_one():
    golden, actual = {"Contents": [{"Key": "k"}]}, {"Contents": {"Key": "k"}}
    policy = [{"path": "$.Contents", "policy": "shape:array-unordered-exact"}]
    assert diff_bodies(golden, actual, [], policy, xml=True) == []


@pytest.mark.parametrize("empty", ["", None, {"member": ""}, {"member": None}])
def test_an_empty_wrapper_is_an_empty_list(empty):
    assert _diff_xml([], empty, "shape:array-unordered-exact", path=_LIST) == []
    assert _diff_xml({"member": [_A]}, empty, "shape:array-unordered", path=_LIST) == [
        (f"{_LIST}.member[0]", "missing")
    ]
    assert _diff_xml({"member": [_A]}, empty, "shape:array-excludes", path=_LIST) == []


def test_multiple_members_grade_unordered():
    policy = "shape:array-unordered-exact"
    assert _diff_xml({"member": [_A, _B]}, {"member": [_B, _A]}, policy) == []
    assert _diff_xml({"member": [_A]}, {"member": [_B, _A]}, policy) == [
        (f'{_LIST}.member[Arn="arn:b"]', "extra")
    ]


def test_excludes_reads_a_single_member_as_a_list_of_one():
    excluded = 'shape:array-excludes:[{"Arn": "arn:a"}]'
    assert _diff_xml({"member": _A}, {"member": _A}, "shape:array-excludes") == [
        (f"{_LIST}.member[0]", "unexpected_present")
    ]
    assert _diff_xml({"member": _A}, {"member": _B}, "shape:array-excludes") == []
    overrides = [{"path": f"{_LIST}.member", "policy": excluded}]
    found = diff_actual_only({"R": {"List": {"member": _A}}}, [], overrides, xml=True)
    assert found == [(f"{_LIST}.member[0]", "unexpected_present")]
    assert diff_actual_only({"R": {"List": {"member": _B}}}, [], overrides, xml=True) == []


@pytest.mark.parametrize(
    "policy",
    [
        "shape:array-unordered",
        "shape:array-unordered-exact",
        "shape:array-excludes",
        'shape:array-excludes:[{"Arn": "arn:a"}]',
    ],
)
def test_a_json_body_keeps_its_type_check(policy):
    path = "$.R.List"
    assert _diff_xml([_A], _A, policy, path=path, xml=False) == [(path, "type_mismatch")]
    assert _diff_xml([_A], {"member": _A}, policy, path=path, xml=False) == [
        (path, "type_mismatch")
    ]


def test_a_golden_scalar_placeholder_is_not_graded_as_an_item():
    golden, actual = {"E": "<shaped-not-asserted>"}, {"E": {"member": ["failure", "notification"]}}
    policy = [{"path": "$.E", "policy": "shape:array-unordered"}]
    assert diff_bodies(golden, actual, [], policy, xml=True) == []


def test_an_empty_golden_list_admits_no_item_under_exact():
    found = _diff_xml("", {"member": _A}, "shape:array-unordered-exact", path=_LIST)
    assert found == [(f"{_LIST}.member[0]", "extra")]


def _step_xml(service, operation, headers=None):
    return {"service": service, "operation": operation, "input": {"headers": headers or {}}}


@pytest.mark.parametrize(
    ("step", "xml"),
    [
        (_step_xml("iam", "ListSAMLProviders"), True),
        (_step_xml("ec2", "DescribeVpcs"), True),
        (_step_xml("s3", "ListObjectsV2"), True),
        (_step_xml("sqs", "ListQueues"), False),
        (
            _step_xml("sqs", "ListQueues", {"content-type": "application/x-www-form-urlencoded"}),
            True,
        ),
        (_step_xml("glue", "SearchTables"), False),
        (
            _step_xml(
                "monitoring", "ListMetrics", {"Content-Type": "application/x-www-form-urlencoded"}
            ),
            True,
        ),
        (
            _step_xml("monitoring", "ListMetrics", {"Content-Type": "application/x-amz-json-1.0"}),
            False,
        ),
        (_step_xml("nosuchservice", "ListThings"), False),
    ],
)
def test_xml_protocol_follows_the_steps_model(step, xml):
    assert xml_protocol(step) is xml


class _Answer:
    endpoint = ""

    def __init__(self, body):
        self.body = body

    def reset(self, path):
        return None

    def fire(self, service, step, body):
        return StepResponse(200, self.body, {}, None)


def _fixture(service, operation):
    path = "$.ListSAMLProvidersResponse.ListSAMLProvidersResult.SAMLProviderList.member"
    return {
        "schema": "sim2real-fixture/v3",
        "id": "fx",
        "phases": [{"name": "task", "kind": "script"}],
        "steps": [
            {
                "index": 1,
                "phase": "task",
                "service": service,
                "operation": operation,
                "region": "us-east-1",
                "input": {"method": "POST", "path": "/", "headers": {}, "body": {}},
                "output": {"status": 200, "body": _saml([_A])},
                "match": {
                    "mode": "golden",
                    "overrides": [{"path": path, "policy": "shape:array-unordered"}],
                },
            }
        ],
    }


def _saml(member):
    listed = {"SAMLProviderList": {"member": member}}
    return {"ListSAMLProvidersResponse": {"ListSAMLProvidersResult": listed}}


def test_a_query_step_replays_a_single_member_as_a_list_of_one():
    answer = _Answer(_saml(_A))
    (verdict,) = replay_fixture(_fixture("iam", "ListSAMLProviders"), answer, "1", "us-east-1")
    assert verdict.passed, verdict.diff_details


@pytest.mark.parametrize("policy", ["shape:array-unordered", "shape:array-unordered-exact"])
def test_a_golden_null_member_of_a_list_of_one_requires_nothing(policy):
    golden = {"member": [{"Arn": "arn:a", "Desc": None}]}
    assert _diff_xml(golden, {"member": _A}, policy) == []
    assert _diff_xml({"member": {"Arn": "arn:a", "Desc": None}}, {"member": [_A]}, policy) == []
    assert _diff_xml(golden, {"member": _A}, policy, path=_LIST) == []


def test_list_shapes_read_a_golden_null_member_of_an_xml_list_as_absent():
    golden = {"R": {"List": {"member": [{"Arn": "arn:x", "Desc": None}]}}}
    actual = {"R": {"List": {"member": [_A, _B]}}}
    shaped = [{"path": f"{_LIST}.member", "policy": "shape:list"}]
    assert diff_bodies(golden, actual, [], shaped, xml=True) == []
    assert diff_bodies(golden, actual, [], [], shape_only=True, xml=True) == []
    lacking = {"R": {"List": {"member": [{}]}}}
    assert diff_bodies(golden, lacking, [], shaped, xml=True) == [
        (f"{_LIST}.member[0]", "value_mismatch")
    ]


@pytest.mark.parametrize("policy", ["shape:list", "shape:non-empty-list"])
def test_list_shapes_read_a_single_member_as_a_list_of_one(policy):
    assert _diff_xml({"member": [_A, _B]}, {"member": _A}, policy) == []
    assert _diff_xml({"member": [_A, _B]}, {"member": _A}, policy, path=_LIST) == []
    assert _diff_xml({"member": _A}, {"member": [_A, _B]}, policy) == []
    assert _diff_xml({"member": [_A]}, {"member": {"Other": 1}}, policy) == [
        (f"{_LIST}.member[0]", "value_mismatch")
    ]
    golden, actual = {"Contents": [{"Key": "k"}]}, {"Contents": {"Key": "j"}}
    shaped = [{"path": "$.Contents", "policy": policy}]
    assert diff_bodies(golden, actual, [], shaped, xml=True) == []


@pytest.mark.parametrize("policy", ["shape:list", "shape:non-empty-list"])
def test_list_shapes_leave_a_golden_scalar_placeholder_ungraded(policy):
    assert _diff_xml("<shaped-not-asserted>", {"member": [_A]}, policy, path=_LIST) == []


@pytest.mark.parametrize("empty", ["", None, {"member": ""}, {"member": None}])
def test_list_shapes_read_an_empty_wrapper_as_an_empty_list(empty):
    assert _diff_xml({"member": [_A]}, empty, "shape:list", path=_LIST) == []
    assert _diff_xml({"member": [_A]}, empty, "shape:non-empty-list", path=_LIST) == [
        (f"{_LIST}.member", "value_mismatch")
    ]


def test_shape_mode_reads_a_single_member_as_a_list_of_one():
    def shaped(golden, actual):
        return diff_bodies({"R": {"List": golden}}, {"R": {"List": actual}}, [], [], True, xml=True)

    assert shaped({"member": [_A, _B]}, {"member": _A}) == []
    assert shaped({"member": _A}, {"member": [_A, _B]}) == []
    assert shaped([_A], _B) == []
    assert shaped({"member": "a"}, {"member": ["a", "b"]}) == []
    assert shaped({"member": [_A]}, {"member": {"Other": 1}}) == [
        (f"{_LIST}.member[0]", "type_mismatch")
    ]


@pytest.mark.parametrize("empty", ["", None, {}, {"member": ""}, {"member": None}])
def test_shape_mode_reads_an_empty_wrapper_as_an_empty_list(empty):
    golden, actual = {"R": {"List": {"member": [_A]}}}, {"R": {"List": empty}}
    assert diff_bodies(golden, actual, [], [], shape_only=True, xml=True) == []
    assert diff_bodies({"R": {"List": ""}}, golden, [], [], shape_only=True, xml=True) == []
    listed = {"R": {"List": [_A, _B]}}
    assert diff_bodies({"R": {"List": ""}}, listed, [], [], shape_only=True, xml=True) == []


def test_shape_mode_reads_an_ec2_item_of_one_as_a_list_of_one():
    golden, actual = {"R": {"Set": {"item": [_A, _B]}}}, {"R": {"Set": {"item": _A}}}
    assert diff_bodies(golden, actual, [], [], shape_only=True, xml=True) == []


def test_shape_mode_keeps_other_type_checks_in_an_xml_body():
    golden = {"R": {"Name": "n", "Tags": {"Key": "k"}, "Desc": ""}}
    actual = {"R": {"Name": {}, "Tags": "t", "Desc": {"Key": "k"}}}
    assert diff_bodies(golden, actual, [], [], shape_only=True, xml=True) == [
        ("$.R.Name", "type_mismatch"),
        ("$.R.Tags", "type_mismatch"),
        ("$.R.Desc", "type_mismatch"),
    ]


@pytest.mark.parametrize("policy", ["shape:list", "shape:non-empty-list"])
def test_a_json_body_keeps_its_list_shape_type_check(policy):
    path = "$.R.List"
    assert _diff_xml([_A], _A, policy, path=path, xml=False) == [(path, "type_mismatch")]
    assert _diff_xml([_A], {"member": [_A]}, policy, path=path, xml=False) == [
        (path, "type_mismatch")
    ]
    assert _diff_xml({"member": [_A]}, {"member": _A}, policy, xml=False) == [
        (f"{_LIST}.member", "type_mismatch")
    ]


def test_a_json_body_keeps_its_shape_mode_type_check():
    golden, actual = {"R": {"List": [_A]}}, {"R": {"List": _A}}
    assert diff_bodies(golden, actual, [], [], shape_only=True) == [(_LIST, "type_mismatch")]
    golden, actual = {"R": {"List": {"member": [_A]}}}, {"R": {"List": ""}}
    assert diff_bodies(golden, actual, [], [], shape_only=True) == [(_LIST, "type_mismatch")]


def test_a_golden_null_member_requires_nothing_of_a_single_xml_member():
    golden = {"R": {"List": {"member": [{"Arn": "arn:x", "Desc": None}]}}}
    single = {"R": {"List": {"member": _A}}}
    shaped = [{"path": f"{_LIST}.member", "policy": "shape:list"}]
    assert diff_bodies(golden, single, [], shaped, xml=True) == []
    assert diff_bodies(golden, single, [], [], shape_only=True, xml=True) == []
    lacking = {"R": {"List": {"member": {"Desc": "d"}}}}
    assert diff_bodies(golden, lacking, [], shaped, xml=True) == [
        (f"{_LIST}.member[0]", "value_mismatch")
    ]
    assert diff_bodies(golden, lacking, [], [], shape_only=True, xml=True) == [
        (f"{_LIST}.member[0]", "type_mismatch")
    ]


_URL_POLICY = r"shape:regex:^https?://abc\.execute-api\.{{region}}\.{{$domain}}/prod$"


class _Caller_domain:
    def __init__(self, body):
        self._body = body

    def reset(self, path):
        return None

    def fire(self, service, step, body):
        return StepResponse(200, self._body, {}, None)


def _doc_domain(policy):
    return {
        "schema": "sim2real-fixture/v3",
        "id": "f",
        "bindings": [{"name": "account", "kind": "env"}, {"name": "region", "kind": "env"}],
        "phases": [{"name": "task", "kind": "script"}],
        "steps": [
            {
                "index": 1,
                "phase": "task",
                "service": "apigateway",
                "operation": "GetStage",
                "input": {"method": "GET", "path": "/", "headers": {}, "body": {}},
                "output": {"status": 200, "body": {"url": "x"}},
                "match": {"mode": "golden", "overrides": [{"path": "$.url", "policy": policy}]},
            }
        ],
    }


def _passes(policy, url):
    doc = _doc_domain(policy)
    return replay_fixture(doc, _Caller_domain({"url": url}), "1", "us-west-2")[0].passed


@pytest.mark.parametrize(
    "url",
    [
        "https://abc.execute-api.us-west-2.amazonaws.com/prod",
        "https://abc.execute-api.us-west-2.amazonaws.com.cn/prod",
        "http://abc.execute-api.us-west-2.localhost:4566/prod",
    ],
)
def test_the_domain_is_not_graded(url):
    assert _passes(_URL_POLICY, url)


@pytest.mark.parametrize(
    "url",
    [
        "https://xyz.execute-api.us-west-2.amazonaws.com/prod",
        "https://abc.execute-api.us-east-1.amazonaws.com/prod",
        "https://abc.appsync-api.us-west-2.amazonaws.com/prod",
        "https://abc.execute-api.us-west-2.amazonaws.com/dev",
        "https://abc.execute-api.us-west-2.amazonaws.com/x/prod",
        "https://abc.execute-api.us-west-2.:4566/prod",
    ],
)
def test_the_labels_scheme_and_path_are_graded(url):
    assert not _passes(_URL_POLICY, url)


def test_the_token_resolves_to_the_domain_pattern():
    resolved = resolve_policy("shape:regex:^{{$domain}}$", {})
    assert resolved == f"shape:regex:^(?:{DOMAIN_PATTERN}|{_EMULATOR_HOST_PATTERN})$"
    pattern = re.compile(resolved[len("shape:regex:") :])
    assert pattern.fullmatch("localhost")
    assert pattern.fullmatch("a.b-c.example:65535")
    assert not pattern.fullmatch("a.b/c")
    assert not pattern.fullmatch("a..b")


def test_a_binding_naming_the_token_stays_literal_text():
    resolved = resolve_policy("shape:regex:^{{v}}$", {"v": "{{$domain}}"})
    assert re.fullmatch(resolved[len("shape:regex:") :], "{{$domain}}")
    assert not re.fullmatch(resolved[len("shape:regex:") :], "localhost")


def test_validation_compiles_the_resolved_token():
    assert policy_defect("$.url", _URL_POLICY) is None
    assert policy_defect("$.url", "shape:regex:^{{$domain}}*$") is not None


_CLOUDFRONT = r"shape:regex:^https://cloudfront\.{{$domain}}/2020-05-31/distribution/E[0-9A-Z]{10}$"


_RDS = r"shape:regex:^db\.c-[a-z0-9]+\.{{region}}\.rds\.{{$domain}}$"


_APPSYNC = (
    r"shape:regex:^wss://[a-z2-7]{26}\.appsync-realtime-api\.{{region}}\.{{$domain}}/graphql$"
)


@pytest.mark.parametrize(
    "policy,value",
    [
        (_CLOUDFRONT, "https://cloudfront.amazonaws.com/2020-05-31/distribution/E0123456789"),
        (_CLOUDFRONT, "http://127.0.0.1:4566/2020-05-31/distribution/E0123456789"),
        (_CLOUDFRONT, "https://localhost:4566/2020-05-31/distribution/E0123456789"),
        (_CLOUDFRONT, "http://[::1]:4566/2020-05-31/distribution/E0123456789"),
        (_RDS, "db.c-abc.us-west-2.rds.amazonaws.com"),
        (_RDS, "10.242.135.2"),
        (_RDS, "localhost:5432"),
        (r"shape:regex:^https://[^/]+/$", "http://f.lambda-url.us-west-2.10.0.0.2:4566/"),
        (r"shape:regex:^wss://[^/]+/graphql$", "ws://a.localhost:4566/graphql"),
        (_RDS, "other.c-abc.us-west-2.rds.10.242.135.2"),
        (_RDS, "db.c-abc.us-east-1.rds.localhost"),
        (_APPSYNC, "ws://0123456789abcdef.appsync-realtime-api.us-west-2.localhost:4566/graphql"),
        (_APPSYNC, "wss://e.us-west-2.127.0.0.1:4566/graphql"),
    ],
)
def test_an_emulator_s_own_host_and_plain_scheme_pass_a_shaped_address(policy, value):
    assert _passes(policy, value)


@pytest.mark.parametrize(
    "policy,value",
    [
        (_CLOUDFRONT, "http://cloudfront.amazonaws.com/2020-05-31/distribution/E0123456789"),
        (_CLOUDFRONT, "https://example.com/2020-05-31/distribution/E0123456789"),
        (_CLOUDFRONT, "http://127.0.0.1:4566/2020-05-31/distribution/bad"),
        (_CLOUDFRONT, "http://127.0.0.1:4566/v1/2020-05-31/distribution/E0123456789"),
        (_RDS, "other.c-abc.us-west-2.rds.amazonaws.com"),
        (_RDS, "db.c-abc.us-east-1.rds.localhost.example.com"),
        (_RDS, "other.c-abc.us-west-2.rds.8.8.8.8"),
        (_APPSYNC, "wss://0123.appsync-realtime-api.us-west-2.amazonaws.com/graphql"),
        (_APPSYNC, "ws://a.localhost:4566/v1/apis/a/graphql"),
        (r"shape:regex:^https://[^/]+/$", "http://example.com/"),
        (r"shape:regex:^https://h\.{{$domain}}/\?r=x\.{{$domain}}$", "https://h.aws/?r=127.0.0.1"),
        (
            r"shape:regex:^https://h\.aws/\?r=https://x\.{{$domain}}$",
            "https://h.aws/?r=https://127.0.0.1",
        ),
        (r"shape:regex:^CN=\*\.elb\.{{$domain}}$", "localhost"),
        (r"shape:regex:^{{$domain}}\.foo$", "[::1].foo"),
        (_CLOUDFRONT, "http://8.8.8.8/2020-05-31/distribution/E0123456789"),
    ],
)
def test_labels_paths_and_aws_hosts_stay_graded(policy, value):
    assert not _passes(policy, value)


def test_inline_flags_stay_at_the_pattern_s_start():
    policy = r"shape:regex:(?i)^[a-z]+\.{{$domain}}$"
    assert policy_defect("$.url", policy) is None
    assert _passes(policy, "ABC.example.com") and _passes(policy, "127.0.0.1:4566")


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "127.0.0.1",
        "10.255.0.9:1",
        "172.31.0.1",
        "192.168.1.1",
        "[::1]:4566",
        "a.b.localhost:4566",
        "lb.elb.10.250.3.2",
        "x.127.0.0.1",
        "8.8.8.8",
        "x.8.8.8.8",
        "localhost.example.com",
        "172.32.0.1",
        "127.999.0.1",
        "[fd00:ec2::254]",
        "[fe80::1]",
        "example.com",
    ],
)
def test_an_emulator_s_host_is_one_the_send_side_accepts(host):
    if re.fullmatch(_EMULATOR_HOST_PATTERN, host):
        assert _is_emulator_authority(host)


@pytest.mark.parametrize(
    "host,matches",
    [
        ("a.b.localhost:4566", True),
        ("lb.elb.10.250.3.2", True),
        ("x.127.0.0.1:1", True),
        ("x.8.8.8.8", False),
        ("localhost.example.com", False),
        ("a.172.32.0.1", False),
        ("a.10.0.0.01", False),
        ("10.0.0.01", False),
    ],
)
def test_a_name_under_an_emulator_s_host_is_one(host, matches):
    assert bool(re.fullmatch(_EMULATOR_HOST_PATTERN, host)) is matches


ETAG = '"b529bc1a900b3ff3770d18a6367d461d"'


XML = {"content-type": "application/xml"}


class _StubCaller:
    def __init__(self, raw: bytes, headers: dict, status: int = 200):
        self._r = StepResponse(status, parse_response_body(raw, headers), headers, None)

    def fire(self, service, step, body):
        return self._r


def _step_unexpected(ignore=(), status=200):
    return {
        "index": 1,
        "phase": "task",
        "service": "s3",
        "operation": "PutObject",
        "input": {"method": "PUT", "path": "/b/k", "headers": {}, "body": "x"},
        "output": {
            "status": status,
            "body": parse_response_body(b"", {"ETag": ETAG}),
        },
        "match": {"mode": "golden", "ignore": list(ignore)},
    }


def _run(raw: bytes, headers: dict, step=None, status=200):
    step = step or _step_unexpected(status=status)
    return _run_step(step, "task", _StubCaller(raw, headers, status), {}, {})


def test_an_empty_body_with_the_etag_header_passes():
    v = _run(b"", {"etag": ETAG})
    assert v.passed is True and v.diffs == []


def test_a_body_where_aws_sends_none_is_named_not_a_missing_etag():
    v = _run(b"<PutObjectOutput/>", {**XML, "etag": ETAG})
    assert v.passed is False
    assert v.diffs == [("$", UNEXPECTED_BODY)]
    (detail,) = v.diff_details
    assert detail["actual"] == {"PutObjectOutput": ""}
    assert detail["expected"] == {"ETag": ETAG}
    assert detail["dimension"] == "field"


def test_a_body_and_a_wrong_etag_header_report_both():
    v = _run(b"<PutObjectOutput/>", {**XML, "etag": '"other"'})
    assert v.passed is False
    assert v.diffs == [("$", UNEXPECTED_BODY), ("$.ETag", "value_mismatch")]
    detail = next(d for d in _describe_diffs(v) if d["path"] == "$.ETag")
    assert detail["actual"] == '"other"'


def test_a_body_without_the_etag_header_still_names_the_etag_missing():
    v = _run(b"<PutObjectOutput/>", XML)
    assert v.passed is False
    assert v.diffs == [("$", UNEXPECTED_BODY), ("$.ETag", "missing")]


def test_an_empty_body_without_the_etag_header_is_an_empty_body():
    v = _run(b"", {})
    assert v.passed is False
    assert v.diffs == [("$", "empty_body")]


def test_an_empty_body_with_a_version_but_no_etag_names_the_etag_missing():
    v = _run(b"", {"x-amz-version-id": "v1"})
    assert v.passed is False
    assert v.diffs == [("$.ETag", "missing")]


def test_a_body_carrying_the_etag_is_graded_as_a_body():
    """The target's own ETag member is graded where it stands; no body diff is invented."""
    raw = json.dumps({"ETag": ETAG, "Other": 1}).encode()
    v = _run(raw, {"content-type": "application/json"})
    assert v.passed is True and v.diffs == []


def test_an_ignored_etag_keeps_its_verdict():
    """With ``$.ETag`` ignored nothing was missing, so a passing step stays passing."""
    step = _step_unexpected(["$.ETag"])
    v = _run(b"<PutObjectOutput/>", {**XML, "etag": ETAG}, step)
    assert v.passed is True and v.diffs == []


def test_an_unexpected_body_on_an_error_step_is_a_field_divergence():
    v = _run(b"<NotModified/>", {**XML, "etag": ETAG}, status=304)
    assert v.diffs[0] == ("$", UNEXPECTED_BODY)
    (detail,) = (d for d in _describe_diffs(v) if d["path"] == "$")
    assert detail["dimension"] == "field"


def test_a_poll_cap_ahead_of_an_unexpected_body_keeps_the_header_value():
    v = _run(b"<PutObjectOutput/>", {**XML, "etag": '"other"'})
    v.diffs.insert(0, ("$", poll_capped_reason(30)))
    detail = next(d for d in _describe_diffs(v) if d["path"] == "$.ETag")
    assert detail["actual"] == '"other"'


_IAM_LIST = "$.R.Policies.member"


def _iam_policy(n: int, version: str = "v1") -> dict:
    return {
        "Arn": f"arn:aws:iam::aws:policy/P{n}",
        "PolicyName": f"P{n}",
        "Path": "/",
        "DefaultVersionId": version,
        "IsAttachable": "true",
        "AttachmentCount": "<shaped-not-asserted>",
    }


def test_a_large_unordered_list_with_a_policy_per_element_grades_fast():
    """Thousands of expected elements, hundreds actual, a policy per element: a fast verdict.

    Some actual elements match, some share an identity but differ in one member, some are extra.
    """
    expected = [_iam_policy(n) for n in range(3000)]
    actual = [{**_iam_policy(n), "AttachmentCount": "7"} for n in range(300)]
    actual += [{**_iam_policy(n, "v2"), "AttachmentCount": "0"} for n in range(300, 350)]
    actual += [{**_iam_policy(n), "AttachmentCount": "1"} for n in range(5000, 5050)]
    overrides = [{"path": _IAM_LIST, "policy": "shape:array-unordered-exact"}]
    overrides += [
        {"path": f"{_IAM_LIST}[{i}].AttachmentCount", "policy": "shape:regex:^[0-9]+$"}
        for i in range(3000)
    ]
    overrides.append({"path": "$.R.RequestId", "policy": "shape:uuid"})

    started = time.monotonic()
    diffs = diff_bodies(
        {"R": {"Policies": {"member": expected}}},
        {"R": {"Policies": {"member": actual}}},
        [],
        overrides,
        xml=True,
    )
    elapsed = time.monotonic() - started

    def label(n: int) -> str:
        return f'{_IAM_LIST}[Arn="arn:aws:iam::aws:policy/P{n}"]'

    assert diffs == (
        [(f"{label(n)}.DefaultVersionId", "value_mismatch") for n in range(300, 350)]
        + [(label(n), "missing") for n in range(350, 3000)]
        + [(label(n), "extra") for n in range(5000, 5050)]
    )
    assert elapsed < 5, f"{elapsed:.1f}s"


def test_a_member_under_a_policy_does_not_rule_an_unordered_pairing_out():
    """A value differing only where a policy or ``ignore`` grades it still pairs the elements."""
    expected = [{"Name": "a", "Size": 1, "Tag": "x"}, {"Name": "b", "Size": 2, "Tag": "y"}]
    actual = [{"Name": "b", "Size": 9, "Tag": "q"}, {"Name": "a", "Size": 5, "Tag": "x"}]
    overrides = [
        {"path": "$.L", "policy": "shape:array-unordered-exact"},
        {"path": "$.L[0].Size", "policy": "type"},
        {"path": "$.L[1].Size", "policy": "type"},
    ]
    assert diff_bodies({"L": expected}, {"L": actual}, ["$.L[*].Tag"], overrides) == []


def test_a_json_document_string_pairs_with_its_other_spelling_in_an_unordered_list():
    """A string holding a JSON document is no exact value: a compacted spelling still pairs."""
    expected = [{"Name": "a", "Doc": '{"x": 1}'}]
    actual = [{"Name": "a", "Doc": '{"x":1}'}]
    overrides = [{"path": "$.L", "policy": "shape:array-unordered-exact"}]
    assert diff_bodies({"L": expected}, {"L": actual}, [], overrides) == []


_POLICY_DOCUMENT = (
    '{"Version":"2012-10-17","Statement":[{"Sid":"s1","Effect":"Allow",'
    '"Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"sqs:SendMessage",'
    '"Resource":"arn:aws:sqs:us-west-2:123456789012:q"}]}'
)


@pytest.mark.parametrize(
    "value", [_POLICY_DOCUMENT, '"Statement":[{"Sid":"s1"', "[not-v6", "a]b,c", "two words"]
)
def test_a_value_whose_pieces_are_not_host_shaped_names_no_host(value):
    """A policy document holds commas, brackets and colons but names no host."""
    assert _hosts(value) == []


@pytest.mark.parametrize(
    "value,hosts",
    [
        ("https://a.example:443/p", ["a.example"]),
        ("a.example:9092,b.example:9092", ["a.example", "b.example"]),
        ("[::1]:4566/path", ["::1"]),
    ],
)
def test_a_url_or_host_list_still_names_its_hosts(value, hosts):
    assert _hosts(value) == hosts
