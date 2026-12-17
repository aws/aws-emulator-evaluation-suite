"""get-item-projection-through-set-index-or-scalar-member-selects-nothing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-item-projection-through-set-index-or-scalar-member-selects-nothing"
GROUP = "projection"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found):
    """A cleanup running undo() that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_active(ddb, ctx, table):
    """Read the table's status every 2 s until it is ACTIVE."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    status = None
    while time.monotonic() < deadline:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"table never became ACTIVE; last status {status!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A projection path indexing into a set or naming a member of a scalar selects nothing: an
    existing item comes back as an empty Item, beside paths that still select their values.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.ProjectionExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-projset-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _until_active(ddb, ctx, table)

    key = {"id": {"S": "sensor-12"}}
    ddb.put_item(TableName=table, Item={
        **key,
        "ports": {"NS": ["80", "443", "8080"]},
        "owners": {"SS": ["ops", "sec"]},
        "site": {"S": "lab-b"},
        "tier": {"N": "3"},
        "events": {"L": [{"S": "boot"}, {"S": "sync"}]},
    })

    def project(expr, item_key=key):
        resp = ddb.get_item(TableName=table, Key=item_key, ProjectionExpression=expr,
                            ConsistentRead=True)
        resp.pop("ResponseMetadata", None)
        return resp

    for expr in ("ports[0]", "owners[1]", "site.code", "tier[0]", "ports[0].code"):
        got = project(expr)
        assert got == {"Item": {}}, f"projecting only {expr!r} returned {got!r}"

    got = project("ports[0], site, owners[0]")
    assert got == {"Item": {"site": {"S": "lab-b"}}}, (
        f"projecting two set indexes beside a string returned {got!r}"
    )

    got = project("events[1], tier.grade")
    assert got == {"Item": {"events": {"L": [{"S": "sync"}]}}}, (
        f"projecting a list index beside a number member returned {got!r}"
    )

    absent = project("ports[0]", {"id": {"S": "sensor-never-written"}})
    assert absent == {}, f"the same projection on an item never written returned {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
