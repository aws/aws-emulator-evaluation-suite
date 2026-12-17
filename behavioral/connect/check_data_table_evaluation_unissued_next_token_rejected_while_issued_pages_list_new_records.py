"""data-table-evaluation-unissued-next-token-rejected-while-issued-pages-list-new-records."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-table-evaluation-unissued-next-token-rejected-while-issued-pages-list-new-records"
GROUP = "pagination"
SERVICES = ["connect"]

_MISSING = ("ResourceNotFoundException",)
_KEY = "code"
_FIELD = "label"
_WRITTEN = {"k1": "alpha", "k2": "bravo", "k3": "charlie"}
_ABSENT_KEY = "k9"
_FORGED_TOKEN = "sim2real-never-handed-out"
_TOKEN_PREFIX = "Pagination token exception in operation 'EvaluateDataTableValues': "
_FORGED_REFUSAL = (
    "ValidationException",
    _TOKEN_PREFIX + "decoding error; possible tampering detected",
)
_REUSED_REFUSAL = (
    "ValidationException",
    _TOKEN_PREFIX + "filter parameters changed in the request",
)
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _guarded(undo, *gone):
    """A teardown that treats only the given not-found codes as already deleted."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return runner


def _wait_active(connect, iid, budget_s):
    """The instance status once it has left CREATION_IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        status = connect.describe_instance(InstanceId=iid)["Instance"]["InstanceStatus"]
        if status != "CREATION_IN_PROGRESS":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still CREATION_IN_PROGRESS after {budget_s}s")
        time.sleep(2)


def _remove_instance(connect, iid, budget_s=300.0):
    """DeleteInstance, then read until the instance is not found."""
    connect.delete_instance(InstanceId=iid)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            connect.describe_instance(InstanceId=iid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _MISSING:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still readable {budget_s}s after its delete")
        time.sleep(2)


def _purge_group(logs, name, budget_s=120.0):
    """Delete the instance's log group until three reads in a row miss it."""
    deadline = time.monotonic() + budget_s
    quiet = 0
    while quiet < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(2)


def _query(keys):
    return [
        {"PrimaryValues": [{"AttributeName": _KEY, "Value": k}], "AttributeNames": [_FIELD]}
        for k in keys
    ]


def _walk(connect, iid, tid, keys, size):
    """Every page of one evaluation, following each NextToken the service hands back."""
    pages = []
    token = None
    for _ in range(20):
        args = dict(InstanceId=iid, DataTableId=tid, Values=_query(keys), MaxResults=size)
        if token:
            args["NextToken"] = token
        page = connect.evaluate_data_table_values(**args)
        pages.append(page)
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"evaluation of {len(keys)} keys still paging after 20 pages")


def _rows(pages):
    """The evaluated values of all pages as comparable tuples."""
    return sorted(
        (
            tuple((p["AttributeName"], p["Value"]) for p in v["PrimaryValues"]),
            v["AttributeName"],
            v["ValueType"],
            v["Found"],
            v["Error"],
            v["EvaluatedValue"],
        )
        for page in pages
        for v in page["Values"]
    )


def _settled_walk(connect, iid, tid, keys, size, want, budget_s=60.0):
    """Walk the evaluation until its rows equal ``want``; raise with the last rows if never."""
    deadline = time.monotonic() + budget_s
    while True:
        pages = _walk(connect, iid, tid, keys, size)
        if _rows(pages) == want:
            return pages
        if time.monotonic() > deadline:
            raise AssertionError(
                f"evaluation with MaxResults={size} returned {_rows(pages)!r}, expected {want!r}"
            )
        time.sleep(2)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the NextToken to be refused, got {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EvaluateDataTableValues pages freshly written records one per page and refuses a NextToken it
    never issued, or one issued for a different query, with ValidationException.

    Reference: https://docs.aws.amazon.com/connect/latest/APIReference/API_EvaluateDataTableValues.html
    """
    connect = ctx.client("connect")
    logs = ctx.client("logs")
    alias = ctx.unique_name("sim2real-dtev-")[:40].rstrip("-")

    # The instance provisions /aws/connect/<alias>; reaped after the instance is gone.
    ctx.on_cleanup(lambda: _purge_group(logs, f"/aws/connect/{alias}"))
    iid = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=alias,
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(_guarded(lambda: _remove_instance(connect, iid), *_MISSING))
    assert re.fullmatch(_UUID, iid), f"CreateInstance returned Id {iid!r}, not a lowercase UUID"
    status = _wait_active(connect, iid, 600.0)
    assert status == "ACTIVE", f"instance settled in {status!r}, expected 'ACTIVE'"

    table = connect.create_data_table(
        InstanceId=iid,
        Name=ctx.unique_name("sim2real-dtev-table"),
        TimeZone="UTC",
        ValueLockLevel="NONE",
        Status="PUBLISHED",
        Tags={"sim2real": CHECK},
    )
    tid = table["Id"]
    ctx.on_cleanup(
        _guarded(lambda: connect.delete_data_table(InstanceId=iid, DataTableId=tid), *_MISSING)
    )
    assert re.fullmatch(_UUID, tid), f"CreateDataTable returned Id {tid!r}, not a lowercase UUID"
    arn_form = (
        rf"arn:[^:]+:connect:{re.escape(ctx.region)}:{ctx.account}:instance/"
        rf"{re.escape(iid)}/data-table/{re.escape(tid)}"
    )
    assert re.fullmatch(arn_form, table["Arn"]), (
        f"data table ARN has {table['Arn'].count(':')} colons and does not name its instance and id"
    )
    for name, primary in ((_KEY, True), (_FIELD, False)):
        connect.create_data_table_attribute(
            InstanceId=iid, DataTableId=tid, Name=name, ValueType="TEXT", Primary=primary
        )

    batch = connect.batch_create_data_table_value(
        InstanceId=iid,
        DataTableId=tid,
        Values=[
            {
                "PrimaryValues": [{"AttributeName": _KEY, "Value": k}],
                "AttributeName": _FIELD,
                "Value": v,
            }
            for k, v in _WRITTEN.items()
        ],
    )
    assert batch["Failed"] == [], f"BatchCreateDataTableValue failed entries: {batch['Failed']!r}"
    record_ids = [s["RecordId"] for s in batch["Successful"]]
    assert all(isinstance(r, str) and re.fullmatch(_UUID, r) for r in record_ids), (
        f"BatchCreateDataTableValue returned RecordIds {record_ids!r}, not lowercase UUIDs"
    )
    assert len(set(record_ids)) == len(record_ids), (
        f"BatchCreateDataTableValue returned {len(set(record_ids))} distinct RecordIds "
        f"for {len(record_ids)} records"
    )
    created = sorted(
        (s["PrimaryValues"][0]["Value"], s["AttributeName"]) for s in batch["Successful"]
    )
    assert created == [(k, _FIELD) for k in sorted(_WRITTEN)], (
        f"BatchCreateDataTableValue reported {created!r} as created"
    )

    keys = sorted(_WRITTEN) + [_ABSENT_KEY]
    want = sorted(
        [(((_KEY, k),), _FIELD, "TEXT", True, False, v) for k, v in _WRITTEN.items()]
        + [(((_KEY, _ABSENT_KEY),), _FIELD, "TEXT", False, False, "")]
    )

    # One value per page: every page but the last hands back a token, the last none.
    paged = _settled_walk(connect, iid, tid, keys, 1, want)
    sizes = [len(p["Values"]) for p in paged]
    assert sizes == [1] * len(keys), f"MaxResults=1 pages held {sizes!r} values"
    tokens = [bool(p.get("NextToken")) for p in paged]
    assert tokens == [True] * (len(keys) - 1) + [False], f"NextToken presence per page: {tokens!r}"

    whole = _walk(connect, iid, tid, keys, 100)
    assert len(whole) == 1 and "NextToken" not in whole[0], (
        f"MaxResults=100 for {len(keys)} keys gave {len(whole)} page(s)"
    )
    assert _rows(whole) == want, f"single-page evaluation returned {_rows(whole)!r}"

    forged = _refusal(
        lambda: connect.evaluate_data_table_values(
            InstanceId=iid, DataTableId=tid, Values=_query(keys), MaxResults=1,
            NextToken=_FORGED_TOKEN,
        )
    )
    assert forged == _FORGED_REFUSAL, f"a never-issued NextToken was answered with {forged!r}"

    issued = paged[0]["NextToken"]
    reused = _refusal(
        lambda: connect.evaluate_data_table_values(
            InstanceId=iid, DataTableId=tid, Values=_query([_ABSENT_KEY]), MaxResults=1,
            NextToken=issued,
        )
    )
    assert reused == _REUSED_REFUSAL, (
        f"a NextToken issued for another Values list was answered with {reused!r}"
    )

    # The refusals leave the table and its paging intact.
    again = _walk(connect, iid, tid, keys, 1)
    assert _rows(again) == want, f"evaluation after the refusals returned {_rows(again)!r}"
    assert [len(p["Values"]) for p in again] == [1] * len(keys), (
        f"MaxResults=1 pages after the refusals held {[len(p['Values']) for p in again]!r} values"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
