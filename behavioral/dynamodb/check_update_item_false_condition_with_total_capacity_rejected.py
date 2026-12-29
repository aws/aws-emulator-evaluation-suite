"""update-item-false-condition-with-total-capacity-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-false-condition-with-total-capacity-rejected"
GROUP = "capacity"
SERVICES = ["dynamodb"]

_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _body_tap(ddb) -> list:
    """Every UpdateItem's HTTP status and JSON body as sent on the wire, before botocore parses it."""
    bodies: list = []

    def keep(http_response=None, **_kwargs) -> None:
        if http_response is not None:
            bodies.append((http_response.status_code, json.loads(http_response.content or b"{}")))

    ddb.meta.events.register("after-call.dynamodb.UpdateItem", keep)
    return bodies


def _last_body(bodies: list, before: int) -> tuple[int, dict]:
    """The one wire body appended since ``before``; anything else is a retry or a lost call."""
    fresh = bodies[before:]
    assert len(fresh) == 1, f"expected exactly one UpdateItem on the wire, saw {len(fresh)}"
    return fresh[0]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the conditional update was expected to be refused but returned {answer!r}")


def _close(ddb, table: str, key: str, expect: str) -> dict:
    """Move the ticket's status from ``expect`` to closed, asking for TOTAL capacity."""
    return ddb.update_item(
        TableName=table,
        Key={"ticket": {"S": key}},
        UpdateExpression="SET #st = :new, edits = edits + :one",
        ConditionExpression="#st = :want",
        ExpressionAttributeNames={"#st": "status"},
        ExpressionAttributeValues={
            ":new": {"S": "closed"}, ":want": {"S": expect}, ":one": {"N": "1"},
        },
        ReturnConsumedCapacity="TOTAL",
    )


def _read(ddb, table: str, key: str):
    return ddb.get_item(TableName=table, Key={"ticket": {"S": key}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An UpdateItem whose ConditionExpression is false fails with ConditionalCheckFailedException,
    carries no ConsumedCapacity although TOTAL was asked for, and leaves the item unchanged.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.ConditionExpressions.html
    """
    ddb = ctx.client("dynamodb")
    bodies = _body_tap(ddb)
    table = ctx.unique_name("sim2real-ddb-uiccf-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "ticket", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "ticket", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    for key in ("t-control", "t-guarded"):
        ddb.put_item(
            TableName=table,
            Item={"ticket": {"S": key}, "status": {"S": "open"}, "edits": {"N": "0"}},
        )

    # The legal neighbour: the same update whose condition holds applies and is billed, and its
    # wire body shows the tap sees ConsumedCapacity when the service sends it.
    mark = len(bodies)
    done = _close(ddb, table, "t-control", "open")
    status, wire = _last_body(bodies, mark)
    assert status == 200 and wire.get("ConsumedCapacity", {}).get("CapacityUnits") == 1.0, (
        f"the satisfied update's wire body must carry 1.0 consumed units, got {status} {wire!r}"
    )
    cc = done.get("ConsumedCapacity")
    assert cc is not None and cc.get("TableName") == table and cc.get("CapacityUnits") == 1.0, (
        f"a satisfied conditional update must report 1.0 units on {table!r}, got {cc!r}"
    )
    control = _read(ddb, table, "t-control")
    assert control == {"ticket": {"S": "t-control"}, "status": {"S": "closed"}, "edits": {"N": "1"}}, (
        f"the satisfied update must close the control ticket, it reads {control!r}"
    )

    mark = len(bodies)
    code, message = _refusal(lambda: _close(ddb, table, "t-guarded", "pending"))
    assert (code, message) == _FAILED, f"expected {_FAILED!r}, got {(code, message)!r}"
    status, wire = _last_body(bodies, mark)
    assert status == 400 and "ConsumedCapacity" not in wire, (
        f"the refused update's wire body must carry no ConsumedCapacity, got {status} "
        f"{wire.get('ConsumedCapacity')!r}"
    )
    guarded = _read(ddb, table, "t-guarded")
    assert guarded == {"ticket": {"S": "t-guarded"}, "status": {"S": "open"}, "edits": {"N": "0"}}, (
        f"the refused update must leave the guarded ticket unchanged, it reads {guarded!r}"
    )

    # Restored condition: the identical request with the value the item holds now applies.
    retried = _close(ddb, table, "t-guarded", "open")
    assert retried.get("ConsumedCapacity", {}).get("CapacityUnits") == 1.0, (
        f"the corrected update must report 1.0 units, got {retried.get('ConsumedCapacity')!r}"
    )
    guarded = _read(ddb, table, "t-guarded")
    assert guarded == {"ticket": {"S": "t-guarded"}, "status": {"S": "closed"}, "edits": {"N": "1"}}, (
        f"the corrected update must close the guarded ticket, it reads {guarded!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
