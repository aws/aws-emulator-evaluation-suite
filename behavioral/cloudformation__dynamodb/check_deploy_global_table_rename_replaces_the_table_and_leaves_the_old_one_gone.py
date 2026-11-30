"""deploy-global-table-rename-replaces-the-table-and-leaves-the-old-one-gone."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-global-table-rename-replaces-the-table-and-leaves-the-old-one-gone"
GROUP = "deploy"
SERVICES = ["cloudformation", "dynamodb"]

_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED", "UPDATE_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _body(table: str, run_tag: str) -> str:
    """One on-demand global table holding only the stack Region's replica."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Orders": {
                "Type": "AWS::DynamoDB::GlobalTable",
                "Properties": {
                    "TableName": table,
                    "BillingMode": "PAY_PER_REQUEST",
                    "AttributeDefinitions": [{"AttributeName": "orderId", "AttributeType": "S"}],
                    "KeySchema": [{"AttributeName": "orderId", "KeyType": "HASH"}],
                    "Replicas": [{
                        "Region": {"Ref": "AWS::Region"},
                        "Tags": [{"Key": "sim2real", "Value": run_tag}],
                    }],
                },
            },
        },
        "Outputs": {"Named": {"Value": {"Ref": "Orders"}}},
    })


def _settle(cfn, stack: str, budget_s: float) -> dict:
    """Poll the stack until it leaves every in-progress status."""
    deadline = time.monotonic() + budget_s
    while True:
        found = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if found["StackStatus"] in _SETTLED:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {found['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _planned(cfn, stack: str, change_set: str, budget_s: float) -> dict:
    """Poll the change set until CloudFormation has finished computing it."""
    deadline = time.monotonic() + budget_s
    while True:
        plan = cfn.describe_change_set(StackName=stack, ChangeSetName=change_set)
        if plan["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return plan
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {plan['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _until_gone(ddb, table: str, budget_s: float) -> tuple[str, str]:
    """Poll DescribeTable until the table is refused as not found; return that refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"table {table!r} still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack: str, budget_s: float) -> None:
    try:
        cfn.delete_stack(StackName=stack)
        end = _settle(cfn, stack, budget_s)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in str(exc):
            return
        raise
    if end["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end['StackStatus']!r}")


def _drop_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _until_gone(ddb, table, 300)


def _left(ctx, cap: float) -> float:
    remaining = ctx.time_left()
    return cap if remaining is None else max(30.0, min(cap, remaining - 30.0))


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """TableName of a global table is create-only: renaming it plans and performs a replacement, so
    the stack then owns an empty table under the new name and the old table and its items are gone.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-dynamodb-globaltable.html
    """
    cfn = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    stack = ctx.unique_name("sim2real-xsvc-gtrename-")
    first = ctx.unique_name("sim2real-xsvc-gt-one-")
    second = ctx.unique_name("sim2real-xsvc-gt-two-")
    stack_tags = [{"Key": "sim2real", "Value": stack}]

    # Registered before the stack so they run after its delete, catching a table it left behind.
    ctx.on_cleanup(lambda: _drop_table(ddb, second))
    ctx.on_cleanup(lambda: _drop_table(ddb, first))
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack, _left(ctx, 900)))

    cfn.create_stack(StackName=stack, TemplateBody=_body(first, stack), Tags=stack_tags)
    built = _settle(cfn, stack, _left(ctx, 600))
    assert built["StackStatus"] == "CREATE_COMPLETE", (
        f"global table stack ended {built['StackStatus']!r}"
    )
    described = ddb.describe_table(TableName=first)["Table"]
    assert described["TableStatus"] == "ACTIVE", f"{first!r} is {described['TableStatus']!r}"

    ddb.put_item(TableName=first, Item={"orderId": {"S": "o-1"}, "qty": {"N": "3"}})
    held = ddb.get_item(TableName=first, Key={"orderId": {"S": "o-1"}}, ConsistentRead=True)
    assert held.get("Item", {}).get("qty") == {"N": "3"}, f"the first table returned {held!r}"

    change_set = ctx.unique_name("sim2real-rename-")
    cfn.create_change_set(StackName=stack, ChangeSetName=change_set,
                          TemplateBody=_body(second, stack), ChangeSetType="UPDATE",
                          Tags=stack_tags)
    plan = _planned(cfn, stack, change_set, _left(ctx, 300))
    assert plan["Status"] == "CREATE_COMPLETE", f"the rename change set ended {plan['Status']!r}"
    changes = [c["ResourceChange"] for c in plan["Changes"]]
    assert [(c["LogicalResourceId"], c["Action"], c["Replacement"]) for c in changes] == [
        ("Orders", "Modify", "True")
    ], f"the rename plans {[(c['LogicalResourceId'], c['Action'], c['Replacement']) for c in changes]!r}"
    named = [d["Target"] for d in changes[0]["Details"] if d["Target"].get("Name") == "TableName"]
    assert [t.get("RequiresRecreation") for t in named] == ["Always"], (
        f"the TableName change carries targets {named!r}; expected one requiring recreation Always"
    )

    cfn.execute_change_set(StackName=stack, ChangeSetName=change_set)
    updated = _settle(cfn, stack, _left(ctx, 900))
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"the rename update ended {updated['StackStatus']!r}"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in updated.get("Outputs", [])}
    assert outputs.get("Named") == second, f"Ref now resolves to {outputs.get('Named')!r}"
    physical = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Orders")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == second, (
        f"the stack's table is {physical['StackResourceDetail']['PhysicalResourceId']!r}"
    )

    renamed = ddb.describe_table(TableName=second)["Table"]
    assert renamed["TableStatus"] == "ACTIVE", f"{second!r} is {renamed['TableStatus']!r}"
    carried = ddb.scan(TableName=second, ConsistentRead=True)
    assert carried["Items"] == [], f"the replacement table holds {carried['Items']!r}; expected none"
    ddb.put_item(TableName=second, Item={"orderId": {"S": "o-2"}, "qty": {"N": "5"}})
    fresh = ddb.get_item(TableName=second, Key={"orderId": {"S": "o-2"}}, ConsistentRead=True)
    assert fresh.get("Item", {}).get("qty") == {"N": "5"}, f"the new table returned {fresh!r}"

    gone = _until_gone(ddb, first, _left(ctx, 300))
    assert gone == ("ResourceNotFoundException",
                    f"Requested resource not found: Table: {first} not found"), (
        f"the replaced table answered {gone!r}"
    )
    write = _refusal(lambda: ddb.put_item(TableName=first, Item={"orderId": {"S": "o-3"}}))
    assert write == ("ResourceNotFoundException", "Requested resource not found"), (
        f"a write to the replaced table answered {write!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
