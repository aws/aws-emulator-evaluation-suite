"""ddb-ltr-get-resource-policy-on-unpolicied-table-unaffected-by-a-siblings-policy-churn."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "ddb-ltr-get-resource-policy-on-unpolicied-table-unaffected-by-a-siblings-policy-churn"
GROUP = "table-inventory-negative"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetResourcePolicy on a table that never had a policy answers PolicyNotFoundException with its
    exact message, including while a sibling table's PutResourcePolicy is still propagating and
    after it settles: resource-policy state is scoped per table ARN, never shared account-wide.
    """
    from botocore.exceptions import ClientError

    ddb = ctx.client("dynamodb")
    bare = ctx.unique_name("sim2real-ddb-ltr-nopol-")
    ctrl = ctx.unique_name("sim2real-ddb-ltr-polctl-")
    _create(ctx, ddb, bare)
    _create(ctx, ddb, ctrl)
    bare_arn = _active(ddb, bare)["TableArn"]
    ctrl_arn = _active(ddb, ctrl)["TableArn"]
    expected = ("PolicyNotFoundException",
                f"Resource-based policy not found for the provided ResourceArn: {bare_arn}")

    got = _error_code_and_message(lambda: ddb.get_resource_policy(ResourceArn=bare_arn))
    assert got == expected, (
        f"GetResourcePolicy on {bare!r} (no policy) returned {got!r}, expected {expected!r}"
    )
    # The table itself is untouched by the refusal.
    assert ddb.describe_table(TableName=bare)["Table"]["TableStatus"] == "ACTIVE", (
        f"{bare!r} is no longer ACTIVE after the refused read"
    )

    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "dynamodb:GetItem", "Resource": ctrl_arn}]}
    rev = ddb.put_resource_policy(ResourceArn=ctrl_arn, Policy=json.dumps(doc))["RevisionId"]

    # Immediately, before anything has waited for the control's own put to propagate: the bare
    # table's answer must not flicker while a sibling table's mutation is still in flight.
    got = _error_code_and_message(lambda: ddb.get_resource_policy(ResourceArn=bare_arn))
    assert got == expected, (
        f"while the control table's PutResourcePolicy was still propagating, {bare!r} returned "
        f"{got!r}, expected {expected!r} -- a policy leaked across tables mid-flight"
    )

    def _get():
        try:
            return ddb.get_resource_policy(ResourceArn=ctrl_arn)["RevisionId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "PolicyNotFoundException":
                return None
            raise

    rev_served = _poll(_get, lambda r: r is not None, timeout_s=120.0,
                       description=f"the control table {ctrl} reads back its policy")
    assert rev_served == rev, f"control policy RevisionId is {rev_served!r}, the put returned {rev!r}"
    got = _error_code_and_message(lambda: ddb.get_resource_policy(ResourceArn=bare_arn))
    assert got == expected, (
        f"after the control table settled into holding a policy, {bare!r} returned {got!r}, "
        f"expected {expected!r} -- a policy leaked across tables"
    )


_KEY = {"AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}]}


def _create(ctx, ddb, name: str) -> dict:
    """Create a one-key table, tagged for cleanup sweeps, and register its delete straight after."""
    resp = ddb.create_table(TableName=name, BillingMode="PAY_PER_REQUEST",
                            Tags=[{"Key": "sim2real", "Value": CHECK}], **_KEY)
    ctx.on_cleanup(lambda: _drop(ddb, name))
    return resp


def _drop(ddb, name: str) -> None:
    """Teardown: a CREATING table refuses DeleteTable, so wait for it to settle first (bounded),
    and a table with a resource-policy update still settling answers DeleteTable with
    ResourceInUseException -- retry past that (bounded) rather than leaking the table."""
    import time

    from botocore.exceptions import ClientError

    deadline = time.monotonic() + 120.0
    while True:
        try:
            status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
            if status == "DELETING":
                return
            if status != "ACTIVE":
                ddb.get_waiter("table_exists").wait(TableName=name,
                                                    WaiterConfig={"Delay": 2, "MaxAttempts": 90})
            ddb.delete_table(TableName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() >= deadline:
                raise
            time.sleep(2)


def _active(ddb, name: str) -> dict:
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return ddb.describe_table(TableName=name)["Table"]


def _error_code_and_message(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; an AssertionError when it succeeds (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    import time

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
