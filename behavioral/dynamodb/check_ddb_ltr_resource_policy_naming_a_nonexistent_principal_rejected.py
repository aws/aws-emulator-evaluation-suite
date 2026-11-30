"""ddb-ltr-resource-policy-naming-a-nonexistent-principal-rejected."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "ddb-ltr-resource-policy-naming-a-nonexistent-principal-rejected"
GROUP = "table-inventory-negative"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutResourcePolicy naming an IAM user that does not yet exist is refused with ValidationException
    and attaches nothing; the identical call succeeds once that user exists, which is the ordering a
    stack granting a user access to a table it also creates depends on.
    """
    from botocore.exceptions import ClientError

    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ddb-ltr-badpr-")
    _create(ctx, ddb, name)
    arn = _active(ddb, name)["TableArn"]
    user_name = ctx.unique_name("sim2real-ddb-ltr-ghost-")
    principal = f"arn:aws:iam::{ctx.account}:user/{user_name}"

    def doc() -> str:
        return json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": principal},
            "Action": ["dynamodb:GetItem", "dynamodb:PutItem"], "Resource": arn}]})

    code, message = _error(lambda: ddb.put_resource_policy(ResourceArn=arn, Policy=doc()))
    expected_invalid = "One or more parameter values were invalid: Invalid principal in policy document."
    assert (code, message) == ("ValidationException", expected_invalid), (
        f"PutResourcePolicy naming the not-yet-created user {principal!r} answered "
        f"({code!r}, {message!r}), expected ('ValidationException', {expected_invalid!r})"
    )

    code, message = _error(lambda: ddb.get_resource_policy(ResourceArn=arn))
    expected_not_found = f"Resource-based policy not found for the provided ResourceArn: {arn}"
    assert (code, message) == ("PolicyNotFoundException", expected_not_found), (
        f"after the refused put, GetResourcePolicy answered ({code!r}, {message!r}); expected "
        f"('PolicyNotFoundException', {expected_not_found!r}) (nothing may have been attached)"
    )

    iam.create_user(UserName=user_name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: iam.delete_user(UserName=user_name))

    rev = _retry_past_invalid_principal(lambda: ddb.put_resource_policy(ResourceArn=arn, Policy=doc()))["RevisionId"]

    def _get():
        try:
            return ddb.get_resource_policy(ResourceArn=arn)["RevisionId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "PolicyNotFoundException":
                return None
            raise

    got = _poll(_get, lambda r: r is not None, timeout_s=120.0,
                description=f"the identical policy on {name} reads back now that {user_name} exists")
    assert got == rev, f"policy RevisionId is {got!r}, the put returned {rev!r}"


_KEY = {"AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}]}


def _create(ctx, ddb, name: str, *, provisioned: bool = False) -> dict:
    """Create a one-key table and register its delete straight after; returns the create response."""
    kw = dict(TableName=name, **_KEY)
    if provisioned:
        kw.update(BillingMode="PROVISIONED",
                  ProvisionedThroughput={"ReadCapacityUnits": 5, "WriteCapacityUnits": 5})
    else:
        kw["BillingMode"] = "PAY_PER_REQUEST"
    resp = ddb.create_table(**kw)
    ctx.on_cleanup(lambda: _drop(ddb, name))
    return resp


def _drop(ddb, name: str) -> None:
    """Teardown: a CREATING table refuses DeleteTable, so wait for it to settle first (bounded)."""
    from botocore.exceptions import ClientError

    try:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "DELETING":
            return
        if status != "ACTIVE":
            ddb.get_waiter("table_exists").wait(TableName=name,
                                                WaiterConfig={"Delay": 2, "MaxAttempts": 90})
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _active(ddb, name: str) -> dict:
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return ddb.describe_table(TableName=name)["Table"]


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; an AssertionError when it succeeds (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it")


def _retry_past_invalid_principal(fn, *, timeout_s=60.0, interval_s=3.0):
    """fn(), retried while IAM's own eventual consistency still serves the principal as unresolvable."""
    import time

    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "ValidationException" or "principal" not in exc.response["Error"].get("Message", "").lower():
                raise
            last = exc
            time.sleep(interval_s)
    raise AssertionError(f"the just-created user never became a resolvable principal in time: {last!r}")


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
