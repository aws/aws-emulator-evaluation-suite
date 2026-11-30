"""ddb-ltr-resource-policy-survives-update-table-with-its-revision-intact."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "ddb-ltr-resource-policy-survives-update-table-with-its-revision-intact"
GROUP = "table-inventory-representation"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Enabling a stream through UpdateTable leaves the table's resource policy attached with the same document and RevisionId, so a put conditioned on that revision still succeeds.

    A table update must not drop or re-issue the policy an inventory reports for it.
    """
    from botocore.exceptions import ClientError

    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddb-ltr-polupd-")
    _create(ctx, ddb, name)
    arn = _active(ddb, name)["TableArn"]

    def doc(actions):
        return {"Version": "2012-10-17", "Statement": [{
            "Sid": "InventoryProbe", "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": actions, "Resource": arn}]}

    def statement(resp):
        s = json.loads(resp["Policy"])["Statement"]
        assert len(s) == 1, f"the stored policy has {len(s)} statements: {s!r}"
        actions = s[0]["Action"] if isinstance(s[0]["Action"], list) else [s[0]["Action"]]
        return s[0]["Sid"], s[0]["Effect"], sorted(actions), s[0]["Resource"]

    def get():
        try:
            return ddb.get_resource_policy(ResourceArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "PolicyNotFoundException":
                return None
            raise

    first_actions = ["dynamodb:GetItem", "dynamodb:PutItem"]
    rev = ddb.put_resource_policy(ResourceArn=arn, Policy=json.dumps(doc(first_actions)))["RevisionId"]
    _poll(lambda: get(), lambda r: r is not None and r["RevisionId"] == rev,
          description=f"GetResourcePolicy on {name} serves revision {rev!r}")

    def update():
        try:
            ddb.update_table(TableName=name, StreamSpecification={
                "StreamEnabled": True, "StreamViewType": "KEYS_ONLY"})
            return True
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceInUseException":
                return False  # the policy put is still being applied to the table
            raise

    _poll(update, lambda ok: ok, description=f"UpdateTable enabling a stream on {name} accepted")
    table = _poll(lambda: ddb.describe_table(TableName=name)["Table"],
                  lambda t: t["TableStatus"] == "ACTIVE" and "LatestStreamArn" in t,
                  timeout_s=180.0, description=f"{name} ACTIVE with a stream")
    assert table["StreamSpecification"] == {"StreamEnabled": True, "StreamViewType": "KEYS_ONLY"}, (
        f"the update left StreamSpecification {table['StreamSpecification']!r}"
    )

    kept = get()
    assert kept is not None, f"the resource policy on {name} is gone after UpdateTable"
    assert (kept["RevisionId"], statement(kept)) == (
            rev, ("InventoryProbe", "Allow", first_actions, arn)), (
        f"after UpdateTable the policy is revision {kept['RevisionId']!r} with {statement(kept)!r}, "
        f"expected revision {rev!r} with the original statement"
    )

    second_actions = ["dynamodb:GetItem"]
    new_rev = ddb.put_resource_policy(ResourceArn=arn, Policy=json.dumps(doc(second_actions)),
                                      ExpectedRevisionId=rev)["RevisionId"]
    assert new_rev != rev, f"a changed policy kept revision {rev!r}; it must mint a new one"
    now = _poll(lambda: get(), lambda r: r is not None and r["RevisionId"] == new_rev,
                description=f"GetResourcePolicy on {name} serves revision {new_rev!r}")
    assert statement(now) == ("InventoryProbe", "Allow", second_actions, arn), (
        f"the conditioned put stored {statement(now)!r}"
    )


_KEY = {"AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}]}


def _create(ctx, ddb, name: str, **extra) -> dict:
    """Create a tagged one-key on-demand table and register its delete straight after."""
    resp = ddb.create_table(TableName=name, BillingMode="PAY_PER_REQUEST",
                            Tags=[{"Key": "sim2real", "Value": CHECK}], **_KEY, **extra)
    ctx.on_cleanup(lambda: _drop(ddb, name))
    return resp


def _drop(ddb, name: str) -> None:
    """Teardown: wait for a settled table, clear deletion protection, delete; a missing table is done.

    DeleteTable answers ResourceInUseException for a while after a resource-policy put is still
    being applied to the table, so the delete itself retries past that instead of leaking it.
    """
    from botocore.exceptions import ClientError

    try:
        table = ddb.describe_table(TableName=name)["Table"]
        if table["TableStatus"] == "DELETING":
            return
        if table["TableStatus"] != "ACTIVE":
            ddb.get_waiter("table_exists").wait(TableName=name,
                                                WaiterConfig={"Delay": 2, "MaxAttempts": 90})
        if table.get("DeletionProtectionEnabled"):
            ddb.update_table(TableName=name, DeletionProtectionEnabled=False)
            _poll(lambda: ddb.describe_table(TableName=name)["Table"],
                  lambda t: t["DeletionProtectionEnabled"] is False,
                  description=f"deletion protection on {name} cleared")
        _poll(lambda: _try_delete(ddb, name), lambda ok: ok,
              description=f"DeleteTable on {name} past any pending policy mutation")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _try_delete(ddb, name: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        ddb.delete_table(TableName=name)
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceInUseException":
            return False
        raise


def _active(ddb, name: str) -> dict:
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return ddb.describe_table(TableName=name)["Table"]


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
