"""data-table-evaluation-pages-every-requested-value-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-table-evaluation-pages-every-requested-value-once"
GROUP = "pagination"
SERVICES = ["connect"]

_MISSING = ("ResourceNotFoundException",)
_KEY = "sku"
_COLUMN = "shade"
_ROWS = 5
_PAGE = 2
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _guarded(undo, *gone: str):
    """Cleanup wrapper: the resource's own not-found codes mean done, every other error raises."""

    def run_guarded() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_guarded


def _await_active(connect, instance_id, budget_s):
    """Read the instance until it leaves CREATION_IN_PROGRESS; return its final status."""
    stop = time.monotonic() + budget_s
    while True:
        state = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if state != "CREATION_IN_PROGRESS":
            return state
        if time.monotonic() > stop:
            raise AssertionError(f"instance still {state!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_instance(connect, instance_id, budget_s=420.0):
    """DeleteInstance, then read it until DescribeInstance answers ResourceNotFoundException."""
    connect.delete_instance(InstanceId=instance_id)
    stop = time.monotonic() + budget_s
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _MISSING:
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"instance still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _purge_group(logs, group, budget_s=150.0):
    """Delete the instance's log group until three consecutive reads no longer list it."""
    stop = time.monotonic() + budget_s
    quiet = 0
    while quiet < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in listed):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {group!r} still listed after {budget_s:.0f}s")
            time.sleep(2)


def _walk(connect, request, limit=10):
    """Every page of EvaluateDataTableValues for ``request``, following NextToken to the end."""
    pages = []
    token = None
    while True:
        extra = {"NextToken": token} if token else {}
        page = connect.evaluate_data_table_values(**request, **extra)
        pages.append(page)
        token = page.get("NextToken")
        if not token:
            return pages
        assert isinstance(token, str) and token, f"NextToken is not a non-empty string: {token!r}"
        if len(pages) >= limit:
            raise AssertionError(f"still paging after {limit} pages of MaxResults={_PAGE}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """EvaluateDataTableValues pages its evaluated values by MaxResults, and following NextToken
    to a page with none returns each requested record exactly once with the value written to it.
    """
    connect = ctx.client("connect")
    logs = ctx.client("logs")
    alias = ctx.unique_name("sim2real-dtpg-")[:40].lower()

    # The instance writes a log group under its alias; reap it once the instance is gone.
    ctx.on_cleanup(lambda: _purge_group(logs, f"/aws/connect/{alias}"))
    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=alias,
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )
    instance_id = made["Id"]
    ctx.on_cleanup(_guarded(lambda: _remove_instance(connect, instance_id), *_MISSING))
    assert isinstance(instance_id, str) and _UUID.fullmatch(instance_id), f"instance id {instance_id!r}"
    instance_arn = rf"arn:[^:]+:connect:{re.escape(ctx.region)}:{re.escape(ctx.account)}:instance/{instance_id}"
    assert re.fullmatch(instance_arn, made["Arn"]), f"instance ARN {made['Arn']!r}"
    status = _await_active(connect, instance_id, 600.0)
    assert status == "ACTIVE", f"instance settled as {status!r}, expected 'ACTIVE'"

    table = connect.create_data_table(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-swatches-"),
        TimeZone="UTC",
        ValueLockLevel="NONE",
        Status="PUBLISHED",
        Tags={"sim2real": CHECK},
    )
    table_id = table["Id"]
    ctx.on_cleanup(
        _guarded(
            lambda: connect.delete_data_table(InstanceId=instance_id, DataTableId=table_id),
            *_MISSING,
        )
    )
    assert isinstance(table_id, str) and re.fullmatch(r"[A-Za-z0-9-]{1,256}", table_id), f"table id {table_id!r}"
    assert re.fullmatch(rf"{instance_arn}/data-table/{table_id}", table["Arn"]), f"table ARN {table['Arn']!r}"

    connect.create_data_table_attribute(
        InstanceId=instance_id, DataTableId=table_id, Name=_KEY, ValueType="TEXT", Primary=True
    )
    connect.create_data_table_attribute(
        InstanceId=instance_id, DataTableId=table_id, Name=_COLUMN, ValueType="TEXT"
    )

    written = {f"item-{n:02d}": f"tone {n * 7}" for n in range(_ROWS)}
    created = connect.batch_create_data_table_value(
        InstanceId=instance_id,
        DataTableId=table_id,
        Values=[
            {"PrimaryValues": [{"AttributeName": _KEY, "Value": k}], "AttributeName": _COLUMN, "Value": v}
            for k, v in written.items()
        ],
    )
    assert created["Failed"] == [], f"BatchCreateDataTableValue failed entries: {created['Failed']!r}"
    records = {}
    for ok in created["Successful"]:
        assert ok["AttributeName"] == _COLUMN, f"success entry for attribute {ok['AttributeName']!r}"
        assert isinstance(ok["RecordId"], str) and ok["RecordId"], f"record id {ok['RecordId']!r}"
        records[ok["PrimaryValues"][0]["Value"]] = ok["RecordId"]
    assert set(records) == set(written), f"created records for {sorted(records)!r}"

    request = {
        "InstanceId": instance_id,
        "DataTableId": table_id,
        "Values": [
            {"PrimaryValues": [{"AttributeName": _KEY, "Value": k}], "AttributeNames": [_COLUMN]}
            for k in written
        ],
        "MaxResults": _PAGE,
    }

    # Values written moments earlier may surface late: walk again until every one is found.
    stop = time.monotonic() + 120.0
    while True:
        pages = _walk(connect, request)
        entries = [v for p in pages for v in p["Values"]]
        if len(entries) == _ROWS and all(v["Found"] for v in entries):
            break
        if time.monotonic() > stop:
            raise AssertionError(
                f"after 120s the walk returned {len(entries)} entries, found flags "
                f"{[v['Found'] for v in entries]!r}"
            )
        time.sleep(2)

    sizes = [len(p["Values"]) for p in pages]
    assert all(1 <= s <= _PAGE for s in sizes), f"page sizes {sizes!r} with MaxResults={_PAGE}"
    assert len(pages) >= 2, f"{_ROWS} values at MaxResults={_PAGE} came back in {len(pages)} page"
    assert "NextToken" not in pages[-1], "the last page still carries a NextToken"

    keys = [v["PrimaryValues"][0]["Value"] for v in entries]
    assert sorted(keys) == sorted(written), f"evaluated keys across pages: {keys!r}"
    for v in entries:
        key = v["PrimaryValues"][0]["Value"]
        got = (v.get("AttributeName"), v.get("ValueType"), v.get("EvaluatedValue"), v.get("Error"))
        want = (_COLUMN, "TEXT", written[key], False)
        assert got == want, f"record {key!r} evaluated as {v!r}, expected {want!r}"

    # One request asking for every value at once agrees with the paged union.
    whole = connect.evaluate_data_table_values(**{**request, "MaxResults": 100})
    assert "NextToken" not in whole, "a page larger than the request still carries a NextToken"
    whole_keys = sorted(v["PrimaryValues"][0]["Value"] for v in whole["Values"])
    assert whole_keys == sorted(written), f"single-page evaluation returned keys {whole_keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
