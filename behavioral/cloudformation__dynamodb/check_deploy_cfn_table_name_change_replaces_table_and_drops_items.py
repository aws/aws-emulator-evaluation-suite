"""deploy-cfn-table-name-change-replaces-table-and-drops-items."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-table-name-change-replaces-table-and-drops-items"
GROUP = "deploy"
SERVICES = ["cloudformation", "dynamodb"]

_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"Name": {"Type": "String"}, "Owner": {"Type": "String"}},
    "Resources": {
        "Ledger": {
            "Type": "AWS::DynamoDB::Table",
            "Properties": {
                "TableName": {"Ref": "Name"},
                "BillingMode": "PAY_PER_REQUEST",
                "AttributeDefinitions": [{"AttributeName": "acct", "AttributeType": "S"}],
                "KeySchema": [{"AttributeName": "acct", "KeyType": "HASH"}],
                "Tags": [
                    {"Key": "sim2real", "Value": CHECK},
                    {"Key": "owner", "Value": {"Ref": "Owner"}},
                ],
            },
        }
    },
})


def _params(name: str, owner: str) -> list:
    return [
        {"ParameterKey": "Name", "ParameterValue": name},
        {"ParameterKey": "Owner", "ParameterValue": owner},
    ]


def _stack_state(cfn, stack: str, done: set, budget: float = 300) -> str:
    """Poll the stack until its status is in ``done``."""
    limit = time.monotonic() + budget
    while True:
        state = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if state in done:
            return state
        if time.monotonic() > limit:
            raise AssertionError(f"stack {stack!r} still {state!r} after {budget} s")
        time.sleep(5)


def _plan(ctx, cfn, stack: str, name: str, owner: str) -> dict:
    """An UPDATE change set for the given parameters, once evaluated, with its Ledger change."""
    cs_name = ctx.unique_name("sim2real-plan-")
    cs = cfn.create_change_set(
        StackName=stack, ChangeSetName=cs_name, ChangeSetType="UPDATE",
        TemplateBody=_TEMPLATE, Parameters=_params(name, owner),
    )
    limit = time.monotonic() + 180
    while True:
        desc = cfn.describe_change_set(ChangeSetName=cs["Id"])
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > limit:
            raise AssertionError(f"change set {cs_name!r} still {desc['Status']!r} after 180 s")
        time.sleep(3)
    assert desc["Status"] == "CREATE_COMPLETE", (
        f"change set {cs_name!r} must evaluate; got {desc['Status']!r} ({desc.get('StatusReason')!r})"
    )
    changes = [c["ResourceChange"] for c in desc["Changes"]]
    assert [c["LogicalResourceId"] for c in changes] == ["Ledger"], (
        f"only Ledger may change; the plan lists {[c['LogicalResourceId'] for c in changes]!r}"
    )
    return {"id": cs["Id"], "change": changes[0]}


def _targets(change: dict) -> list:
    """The distinct (attribute, property name, recreation) targets of a resource change."""
    return sorted(set(
        (d["Target"]["Attribute"], d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
        for d in change.get("Details", [])
    ))


def _gone(ddb, table: str) -> tuple:
    """(code, message) once DescribeTable stops finding ``table``."""
    limit = time.monotonic() + 180
    while True:
        try:
            state = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > limit:
            raise AssertionError(f"table {table!r} still {state!r} after 180 s")
        time.sleep(4)


def _delete_stack(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _delete_table(ddb, table: str) -> None:
    """Backstop for a table the stack did not remove."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """TableName is create-only: a change set renaming the table plans Replacement True, executing it
    swaps in an empty table under the new name and deletes the old one, while a tag edit stays in place.
    """
    cfn = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    stack = ctx.unique_name("sim2real-xsvc-rename-")
    first = ctx.unique_name("sim2real-xsvc-ledger-a-")
    second = ctx.unique_name("sim2real-xsvc-ledger-b-")

    ctx.on_cleanup(lambda t=second: _delete_table(ddb, t))
    ctx.on_cleanup(lambda t=first: _delete_table(ddb, t))
    cfn.create_stack(StackName=stack, TemplateBody=_TEMPLATE, Parameters=_params(first, "alpha"),
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda s=stack: _delete_stack(cfn, s))
    made = _stack_state(cfn, stack, {"CREATE_COMPLETE", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"})
    assert made == "CREATE_COMPLETE", f"stack {stack!r} must create; ended {made!r}"

    ddb.put_item(TableName=first, Item={"acct": {"S": "a-1"}, "balance": {"N": "42"}})
    before = ddb.get_item(TableName=first, Key={"acct": {"S": "a-1"}}, ConsistentRead=True)
    assert before.get("Item", {}).get("balance") == {"N": "42"}, f"seed item must read back; {before!r}"

    in_place = _plan(ctx, cfn, stack, first, "beta")
    assert in_place["change"]["Replacement"] == "False", (
        f"a tag edit must not replace the table; Replacement {in_place['change']['Replacement']!r}"
    )
    assert _targets(in_place["change"]) == [("Properties", "Tags", "Never")], (
        f"a tag edit must touch Tags only, never recreating; details {_targets(in_place['change'])!r}"
    )
    cfn.delete_change_set(ChangeSetName=in_place["id"])

    rename = _plan(ctx, cfn, stack, second, "alpha")
    assert (rename["change"]["Action"], rename["change"]["Replacement"]) == ("Modify", "True"), (
        f"renaming must plan Modify with Replacement True; got "
        f"{(rename['change']['Action'], rename['change']['Replacement'])!r}"
    )
    assert _targets(rename["change"]) == [("Properties", "TableName", "Always")], (
        f"the rename must be a TableName change that always recreates; {_targets(rename['change'])!r}"
    )

    cfn.execute_change_set(ChangeSetName=rename["id"])
    moved = _stack_state(cfn, stack, {"UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
                                      "UPDATE_ROLLBACK_FAILED"}, budget=420)
    assert moved == "UPDATE_COMPLETE", f"the rename must complete; stack ended {moved!r}"
    physical = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Ledger")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert physical == second, f"Ledger must now be the renamed table; physical id {physical!r}"

    fresh = ddb.describe_table(TableName=second)["Table"]
    assert fresh["TableStatus"] == "ACTIVE", f"the new table must be ACTIVE; {fresh['TableStatus']!r}"
    carried = ddb.get_item(TableName=second, Key={"acct": {"S": "a-1"}}, ConsistentRead=True)
    assert "Item" not in carried, f"a replacement starts empty; the new table holds {carried['Item']!r}"

    got = _gone(ddb, first)
    assert got == ("ResourceNotFoundException",
                   f"Requested resource not found: Table: {first} not found"), (
        f"the old table must be deleted by the replacement; DescribeTable said {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
