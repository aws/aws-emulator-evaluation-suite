"""put-item-on-a-creating-table-rejected-until-active."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-on-a-creating-table-rejected-until-active"
GROUP = "table_lifecycle"
SERVICES = ["dynamodb"]

NOT_READY = ("ResourceNotFoundException", "Requested resource not found")


def _drop_table(ddb, name: str) -> None:
    """Wait out CREATING (DeleteTable refuses it), delete, and wait until the table is gone."""
    try:
        ddb.get_waiter("table_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _await_served(ddb, table: str, control: dict, attempts: int = 10) -> None:
    """Write a control item and read it back, retrying only not found, until the item path serves the table."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            ddb.put_item(TableName=table, Item=control)
            got = ddb.get_item(TableName=table, Key={"pk": control["pk"]}, ConsistentRead=True).get("Item")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == attempts - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 2.0)
            continue
        assert got == control, f"the control item on the ACTIVE table reads back as {got!r}, expected {control!r}"
        return


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """CreateTable answers CREATING, and a PutItem sent straight after it is refused as not found
    and stores nothing; once the ACTIVE table serves a control item, the same PutItem succeeds.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_CreateTable.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-creating-")
    early = {"pk": {"S": "written-early"}, "v": {"S": "one"}}

    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    started = created["TableDescription"]["TableStatus"]
    assert started == "CREATING", f"CreateTable answered status {started!r}, expected 'CREATING'"

    try:
        ddb.put_item(TableName=table, Item=early)
        refused = None
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert refused == NOT_READY, (
        f"a PutItem on the table CreateTable reported CREATING answered {refused!r} "
        f"(None means accepted), expected the refusal {NOT_READY!r}"
    )

    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    _await_served(ddb, table, {"pk": {"S": "served-control"}, "v": {"S": "control"}})
    seen = ddb.get_item(TableName=table, Key={"pk": early["pk"]}, ConsistentRead=True)
    assert "Item" not in seen, f"the refused early write left an item behind: {seen['Item']!r}"

    ddb.put_item(TableName=table, Item=early)
    stored = ddb.get_item(TableName=table, Key={"pk": early["pk"]}, ConsistentRead=True).get("Item")
    assert stored == early, f"the same PutItem on the ACTIVE table stored {stored!r}, expected {early!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
