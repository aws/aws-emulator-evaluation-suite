"""A ``paginate`` step follows the token through botocore and grades every page's items as one.

``shape:pages-exact``: a paginated listing's pages together are exactly the golden set.
"""

import json
from urllib.parse import parse_qs, urlsplit

import botocore.exceptions
import botocore.httpsession
import pytest
from botocore.awsrequest import AWSResponse
from botocore.credentials import Credentials

from fidelity_tests_runner.wire.caller import BotocoreCaller, StepResponse
from fidelity_tests_runner.wire.replay import replay_fixture, replayable_reason

EMULATOR = "http://localhost:4566"


CREDS = Credentials("AKIDEXAMPLE", "secret")


UNORDERED = "shape:array-unordered-exact"


class _Raw:
    def __init__(self, body: bytes):
        self._body = body

    def stream(self, *_a, **_k):
        yield self._body

    def read(self, *_a, **_k):
        body, self._body = self._body, b""
        return body


@pytest.fixture
def wire(monkeypatch):
    """Answer each request botocore sends with ``wire.pages[token]``; ``wire.sent`` logs them."""

    class Wire:
        pages: dict = {}
        token = staticmethod(lambda request: None)
        status: dict = {}
        sent: list = []

    def send(self, request):
        Wire.sent.append(request)
        token = Wire.token(request)
        if token == "boom":
            raise botocore.exceptions.EndpointConnectionError(endpoint_url=request.url)
        body = Wire.pages[token]
        return AWSResponse(request.url, Wire.status.get(token, 200), {}, _Raw(body.encode()))

    monkeypatch.setattr(botocore.httpsession.URLLib3Session, "send", send)
    monkeypatch.setattr("botocore.endpoint.time.sleep", lambda _s: None)
    Wire.sent = []
    return Wire


def _doc(step: dict) -> dict:
    return {
        "schema": "sim2real-fixture/v3",
        "id": "svc-catalog-x",
        "scenario": "catalog-x",
        "task": "a paged catalog",
        "metadata": {"source": "test", "service": step["service"]},
        "bindings": [{"name": "account", "kind": "env"}, {"name": "region", "kind": "env"}],
        "phases": [{"name": "task", "kind": "script"}],
        "steps": [{"index": 1, "phase": "task", "region": "us-west-2", **step}],
    }


def _replay(doc, caller=None):
    caller = caller or BotocoreCaller(EMULATOR, "us-west-2", CREDS)
    (v,) = replay_fixture(doc, caller, "123456789012", "us-west-2")
    return v


def _json_body(request) -> dict:
    return json.loads(request.body or b"{}")


def _dms(golden_items, max_pages=5):
    return _doc(
        {
            "service": "dms",
            "operation": "DescribeOrderableReplicationInstances",
            "input": {
                "method": "POST",
                "path": "/",
                "headers": {
                    "Content-Type": "application/x-amz-json-1.1",
                    "X-Amz-Target": "AmazonDMSv20160101.DescribeOrderableReplicationInstances",
                },
                "body": {"MaxRecords": 2},
            },
            "output": {"status": 200, "body": {"OrderableReplicationInstances": golden_items}},
            "match": {
                "mode": "golden",
                "overrides": [{"path": "$.OrderableReplicationInstances", "policy": UNORDERED}],
            },
            "paginate": {
                "input_token": "Marker",
                "output_token": "Marker",
                "items": "OrderableReplicationInstances",
                "max_pages": max_pages,
            },
        }
    )


def _items(*names):
    return [{"ReplicationInstanceClass": n} for n in names]


def _dms_pages(wire, pages: dict):
    wire.token = staticmethod(lambda r: _json_body(r).get("Marker"))
    wire.pages = {
        k: json.dumps({"OrderableReplicationInstances": _items(*v[0]), **v[1]})
        for k, v in pages.items()
    }


def test_json_pages_are_followed_and_joined_in_page_order(wire):
    _dms_pages(wire, {None: (["a", "b"], {"Marker": "m1"}), "m1": (["c"], {})})
    v = _replay(_dms(_items("c", "b", "a")), BotocoreCaller(EMULATOR, "us-west-2", CREDS))
    assert v.passed, v.diff_details
    assert v.pages == 2 and v.to_dict()["pages"] == 2
    assert [_json_body(r) for r in wire.sent] == [
        {"MaxRecords": 2},
        {"MaxRecords": 2, "Marker": "m1"},
    ]
    assert v.actual_body == {"OrderableReplicationInstances": _items("a", "b", "c")}


def test_a_target_that_cuts_fewer_pages_passes_when_the_items_agree(wire):
    _dms_pages(wire, {None: (["a", "b", "c"], {})})
    v = _replay(_dms(_items("a", "b", "c")))
    assert v.passed and v.pages == 1 and len(wire.sent) == 1


def test_a_target_whose_pages_hold_fewer_items_fails(wire):
    _dms_pages(wire, {None: (["a"], {"Marker": "m1"}), "m1": (["b"], {})})
    v = _replay(_dms(_items("a", "b", "c")))
    assert not v.passed and v.diffs


def test_a_token_that_cycles_fails_without_looping(wire):
    _dms_pages(wire, {None: (["a"], {"Marker": "m1"}), "m1": (["b"], {"Marker": "m1"})})
    v = _replay(_dms(_items("a", "b")))
    assert not v.passed and len(wire.sent) == 2
    assert v.diffs == [("$.Marker", "paginate: page 2 repeats page 1's token")]


def test_a_token_still_present_after_max_pages_fails(wire):
    pages = {None: (["a"], {"Marker": "m1"})}
    pages |= {f"m{i}": ([f"x{i}"], {"Marker": f"m{i + 1}"}) for i in range(1, 9)}
    _dms_pages(wire, pages)
    v = _replay(_dms(_items("a", "x1", "x2"), max_pages=3))
    assert not v.passed and len(wire.sent) == 3 and v.pages == 3
    assert ("$.Marker", "paginate: more than max_pages 3 pages") in v.diffs


def test_a_later_page_lost_in_transport_is_a_transport_error(wire):
    _dms_pages(wire, {None: (["a"], {"Marker": "boom"})})
    v = _replay(_dms(_items("a", "b")))
    assert not v.passed and v.status is None and v.error and not v.status_ok


def test_a_later_page_that_errors_is_graded_as_the_step_response(wire):
    _dms_pages(wire, {None: (["a"], {"Marker": "m1"}), "m1": ([], {})})
    wire.status = {"m1": 400}
    v = _replay(_dms(_items("a")))
    wire.status = {}
    assert not v.passed and v.status == 400 and not v.status_ok


def test_a_first_page_that_errors_is_not_followed(wire):
    _dms_pages(wire, {None: (["a"], {"Marker": "m1"})})
    wire.status = {None: 400}
    v = _replay(_dms(_items("a")))
    wire.status = {}
    assert v.status == 400 and v.pages == 0 and len(wire.sent) == 1


def _form(request) -> dict:
    body = request.body if isinstance(request.body, str) else (request.body or b"").decode()
    return {k: v[0] for k, v in parse_qs(body).items()}


def _rds_page(names, marker=None):
    members = "".join(f"<DBEngineVersion><Engine>{n}</Engine></DBEngineVersion>" for n in names)
    tail = f"<Marker>{marker}</Marker>" if marker else ""
    return (
        "<DescribeDBEngineVersionsResponse><DescribeDBEngineVersionsResult>"
        f"<DBEngineVersions>{members}</DBEngineVersions>{tail}"
        "</DescribeDBEngineVersionsResult></DescribeDBEngineVersionsResponse>"
    )


def test_query_pages_take_the_token_as_a_form_field(wire):
    wire.token = staticmethod(lambda r: _form(r).get("Marker"))
    wire.pages = {None: _rds_page(["a", "b"], "m1"), "m1": _rds_page(["c"])}
    result = "$.DescribeDBEngineVersionsResponse.DescribeDBEngineVersionsResult"
    items = f"{result}.DBEngineVersions.DBEngineVersion"
    golden = {
        "DescribeDBEngineVersionsResponse": {
            "DescribeDBEngineVersionsResult": {
                "DBEngineVersions": {"DBEngineVersion": [{"Engine": e} for e in "cab"]}
            }
        }
    }
    doc = _doc(
        {
            "service": "rds",
            "operation": "DescribeDBEngineVersions",
            "input": {
                "method": "POST",
                "path": "/",
                "headers": {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
                "body": {"Action": "DescribeDBEngineVersions", "Version": "2014-10-31"},
            },
            "output": {"status": 200, "body": golden},
            "match": {"mode": "golden", "overrides": [{"path": items, "policy": UNORDERED}]},
            "paginate": {
                "input_token": "Marker",
                "output_token": f"{result}.Marker",
                "items": items,
                "max_pages": 4,
            },
        }
    )
    v = _replay(doc)
    assert v.passed, v.diff_details
    assert _form(wire.sent[1])["Marker"] == "m1" and _form(wire.sent[1])["Action"]
    assert "Marker" not in json.dumps(v.actual_body)  # the last page left no token


def _zones_page(ids, marker=None):
    zones = "".join(f"<HostedZone><Id>{i}</Id></HostedZone>" for i in ids)
    tail = f"<NextMarker>{marker}</NextMarker><IsTruncated>true</IsTruncated>" if marker else ""
    return (
        '<ListHostedZonesResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">'
        f"<HostedZones>{zones}</HostedZones>{tail}</ListHostedZonesResponse>"
    )


def test_rest_xml_pages_take_the_token_in_the_query_and_one_item_is_a_list(wire):
    def token(request):
        return parse_qs(urlsplit(request.url).query).get("marker", [None])[0]

    wire.token = staticmethod(token)
    wire.pages = {None: _zones_page(["Z1", "Z2"], "Z3"), "Z3": _zones_page(["Z3"])}
    items = "$.ListHostedZonesResponse.HostedZones.HostedZone"
    golden = {
        "ListHostedZonesResponse": {
            "HostedZones": {"HostedZone": [{"Id": "Z3"}, {"Id": "Z1"}, {"Id": "Z2"}]}
        }
    }
    doc = _doc(
        {
            "service": "route53",
            "operation": "ListHostedZones",
            "input": {"method": "GET", "path": "/2013-04-01/hostedzone?maxitems=2", "body": {}},
            "output": {"status": 200, "body": golden},
            "match": {"mode": "golden", "overrides": [{"path": items, "policy": UNORDERED}]},
            "paginate": {
                "input_token": "Marker",
                "output_token": "$.ListHostedZonesResponse.NextMarker",
                "items": items,
                "max_pages": 4,
            },
        }
    )
    v = _replay(doc)
    assert v.passed, v.diff_details
    assert parse_qs(urlsplit(wire.sent[1].url).query) == {"maxitems": ["2"], "marker": ["Z3"]}


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"max_pages": 0}, "max_pages"),
        ({"max_pages": None}, "exactly"),
        ({"items": []}, "paginate.items"),
        ({"output_token": "$headers.x-next"}, "body member"),
        ({"input_token": "NoSuchMember"}, "no input member"),
    ],
)
def test_a_malformed_paginate_is_a_fixture_defect(change, reason):
    doc = _dms(_items("a"))
    spec = doc["steps"][0]["paginate"]
    for k, v in change.items():
        if v is None:
            del spec[k]
        else:
            spec[k] = v
    assert replayable_reason(_dms(_items("a"))) is None
    assert reason in replayable_reason(doc)


def test_a_token_member_outside_the_query_header_or_json_body_is_a_fixture_defect():
    uri = _doc(
        {
            "service": "s3",
            "operation": "GetObject",
            "input": {"method": "GET", "path": "/b/k", "body": {}},
            "output": {"status": 200},
            "match": {"mode": "status-only"},
            "paginate": {"input_token": "Key", "output_token": "N", "items": "L", "max_pages": 2},
        }
    )
    assert "serialized in the uri" in replayable_reason(uri)


def test_a_step_without_paginate_reports_no_pages():
    class One:
        endpoint = ""

        def fire(self, service, step, body):
            return StepResponse(200, {"L": [1], "N": "t"}, {}, None)

    doc = _doc(
        {
            "service": "dms",
            "operation": "DescribeOrderableReplicationInstances",
            "input": {"method": "POST", "path": "/", "headers": {}, "body": {}},
            "output": {"status": 200, "body": {"L": [1], "N": "t"}},
            "match": {"mode": "golden"},
        }
    )
    v = _replay(doc, One())
    assert v.passed and v.pages == 0


def test_a_step_graded_on_status_alone_is_sent_once(wire):
    _dms_pages(wire, {None: (["a"], {"Marker": "m1"}), "m1": (["a"], {"Marker": "m1"})})
    doc = _dms(_items("a"))
    doc["steps"][0]["match"] = {"mode": "status-only"}
    v = _replay(doc)
    assert v.passed and v.pages == 0 and len(wire.sent) == 1


def test_a_step_with_no_golden_body_is_still_paged(wire):
    """Recording replays a step before its golden exists; the pages are what it records."""
    _dms_pages(wire, {None: (["a"], {"Marker": "m1"}), "m1": (["b"], {})})
    doc = _dms(_items("a", "b"))
    doc["steps"][0]["output"].pop("body")
    v = _replay(doc)
    assert v.pages == 2 and len(wire.sent) == 2


def test_a_path_through_a_list_member_is_left_alone():
    from fidelity_tests_runner.wire.paginate import _put

    body = {"L": [{"a": 1}], "M": {}}
    _put(body, "$.L.Marker", "t")
    _put(body, "$.M.N.O", "t")
    assert body == {"L": [{"a": 1}], "M": {"N": {"O": "t"}}}


class _Pages:
    """Answers each step with the next canned body."""

    def __init__(self, *bodies):
        self.bodies = list(bodies)
        self.endpoint = ""

    def reset(self, path):
        return None

    def fire(self, service, step, body):
        return StepResponse(200, self.bodies.pop(0), {}, None)


def _step(index, golden, overrides=()):
    return {
        "index": index,
        "phase": "task",
        "service": "fis",
        "operation": "List",
        "region": "us-west-2",
        "input": {"method": "GET", "path": "/", "headers": {}, "body": {}},
        "output": {"status": 200, "body": golden},
        "match": {"mode": "golden", "overrides": list(overrides)},
    }


def _doc_pages(last_policy="shape:pages-exact:1"):
    created = [{"id": "{{a}}"}, {"id": "{{b}}"}, {"id": "{{c}}"}]
    return {
        "schema": "sim2real-fixture/v3",
        "id": "fx",
        "bindings": [{"name": n, "kind": "input", "pinned": n.upper()} for n in "abc"],
        "phases": [{"name": "task", "kind": "script"}],
        "steps": [
            _step(1, {"L": [{"id": "^"}]}, [{"path": "$.L", "policy": "shape:list"}]),
            _step(2, {"L": created}, [{"path": "$.L", "policy": last_policy}]),
        ],
    }


def test_two_pages_holding_the_created_set_pass_in_any_order():
    pages = _Pages({"L": [{"id": "C"}, {"id": "A"}]}, {"L": [{"id": "B"}]})
    verdicts = replay_fixture(_doc_pages(), pages, "1", "us-west-2")
    assert all(v.passed for v in verdicts), [v.diff_details for v in verdicts]


def test_an_element_on_both_pages_or_a_foreign_one_fails():
    for second in ({"L": [{"id": "A"}]}, {"L": [{"id": "B"}, {"id": "Z"}]}):
        pages = _Pages({"L": [{"id": "C"}, {"id": "A"}]}, second)
        _, last = replay_fixture(_doc_pages(), pages, "1", "us-west-2")
        assert not last.passed and last.diffs


def test_a_last_page_without_the_list_still_joins_the_earlier_pages():
    pages = _Pages({"L": [{"id": "A"}, {"id": "B"}, {"id": "C"}]}, {"next": None})
    _, last = replay_fixture(_doc_pages(), pages, "1", "us-west-2")
    assert last.passed, last.diff_details


def test_naming_a_step_that_is_not_earlier_is_a_fixture_defect():
    assert replayable_reason(_doc_pages()) is None
    assert "not an earlier step" in replayable_reason(_doc_pages("shape:pages-exact:2"))
    assert "not an earlier step" in replayable_reason(_doc_pages("shape:pages-exact:7"))


_RESULT = "$.ListInstanceProfilesResponse.ListInstanceProfilesResult"


def _xml(profiles):
    """A ListInstanceProfiles body as XML parses: one member is a dict, none is ``""``."""
    if not profiles:
        listed = ""
    else:
        members = [{"InstanceProfileName": p} for p in profiles]
        listed = {"member": members[0] if len(members) == 1 else members}
    return {
        "ListInstanceProfilesResponse": {"ListInstanceProfilesResult": {"InstanceProfiles": listed}}
    }


def _xml_doc(path, golden_names, pages=(1, 2)):
    golden = _xml(golden_names)
    golden["ListInstanceProfilesResponse"]["ListInstanceProfilesResult"]["InstanceProfiles"] = {
        "member": [{"InstanceProfileName": p} for p in golden_names]
    }
    steps = [_step(i, None) for i in pages]
    policy = "shape:pages-exact:" + ",".join(map(str, pages))
    steps.append(_step(len(pages) + 1, golden, [{"path": path, "policy": policy}]))
    return {
        "schema": "sim2real-fixture/v3",
        "id": "fx",
        "bindings": [],
        "phases": [{"name": "task", "kind": "script"}],
        "steps": steps,
    }


def test_an_xml_last_page_holding_one_member_joins_it():
    for path in (f"{_RESULT}.InstanceProfiles.member", f"{_RESULT}.InstanceProfiles"):
        doc = _xml_doc(path, ["a", "b", "c", "d"])
        pages = _Pages(_xml(["c", "a"]), _xml(["b"]), _xml(["d"]))
        *_, last = replay_fixture(doc, pages, "1", "us-west-2")
        assert last.passed, (path, last.diff_details)
        joined = last.actual_body["ListInstanceProfilesResponse"]["ListInstanceProfilesResult"]
        assert len(joined["InstanceProfiles"]["member"]) == 4


def test_an_xml_join_short_of_or_beyond_the_golden_set_fails_at_the_wrapper_or_its_member():
    for path in (f"{_RESULT}.InstanceProfiles.member", f"{_RESULT}.InstanceProfiles"):
        for last_page in (["d"], ["d", "z"], []):
            doc = _xml_doc(path, ["a", "b", "c", "d", "e"])
            pages = _Pages(_xml(["c", "a"]), _xml(["b"]), _xml(last_page))
            *_, last = replay_fixture(doc, pages, "1", "us-west-2")
            assert not last.passed and last.diffs, (path, last_page)


def test_an_empty_xml_last_page_still_joins_the_earlier_pages():
    doc = _xml_doc(f"{_RESULT}.InstanceProfiles.member", ["a", "b"], pages=(1,))
    *_, last = replay_fixture(doc, _Pages(_xml(["a", "b"]), _xml([])), "1", "us-west-2")
    assert last.passed, last.diff_details


def test_a_wrapper_policy_grades_the_elements_under_the_member_path():
    doc = _xml_doc(f"{_RESULT}.InstanceProfiles", ["a", "b"], pages=(1,))
    for i in (0, 1):
        shaped = f"{_RESULT}.InstanceProfiles.member[{i}].InstanceProfileName"
        doc["steps"][-1]["match"]["overrides"].append({"path": shaped, "policy": "type"})
    *_, last = replay_fixture(doc, _Pages(_xml(["x"]), _xml(["y"])), "1", "us-west-2")
    assert last.passed, last.diff_details


def test_json_pages_join_as_lists_and_a_dict_page_contributes_nothing():
    from fidelity_tests_runner.wire.replay import _join_pages

    overrides = [{"path": "$.L", "policy": "shape:pages-exact:1,2"}]
    responses = {1: {"L": [{"id": "A"}]}, 2: {"L": {"id": "B"}}}
    joined = _join_pages({"L": [{"id": "C"}], "N": 1}, overrides, responses)
    assert joined == {"L": [{"id": "A"}, {"id": "C"}], "N": 1}
    assert _join_pages({"N": 1}, overrides, {1: {"L": {"member": "x", "y": 1}}}) == {
        "N": 1,
        "L": [],
    }

    pages = _Pages({"L": {"id": "A"}}, {"L": [{"id": "B"}, {"id": "C"}]})
    _, last = replay_fixture(_doc_pages(), pages, "1", "us-west-2")
    assert not last.passed and last.diffs
