"""deploy-global-table-arn-is-read-only-set-in-template-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-global-table-arn-is-read-only-set-in-template-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "dynamodb"]

_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _body(table: str, run_tag: str, arn: str | None = None) -> str:
    """A single-Region on-demand global table exporting its Arn and TableId through Fn::GetAtt."""
    props = {
        "TableName": table,
        "BillingMode": "PAY_PER_REQUEST",
        "AttributeDefinitions": [{"AttributeName": "sku", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "sku", "KeyType": "HASH"}],
        "Replicas": [{
            "Region": {"Ref": "AWS::Region"},
            "Tags": [{"Key": "sim2real", "Value": run_tag}],
        }],
    }
    if arn is not None:
        props["Arn"] = arn
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Catalog": {"Type": "AWS::DynamoDB::GlobalTable", "Properties": props}},
        "Outputs": {
            "CatalogArn": {"Value": {"Fn::GetAtt": ["Catalog", "Arn"]}},
            "CatalogId": {"Value": {"Fn::GetAtt": ["Catalog", "TableId"]}},
        },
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


def _handler_code(reason: str) -> str | None:
    """The HandlerErrorCode a resource handler's refusal carries, read from its event."""
    found = re.search(r"HandlerErrorCode: (\w+)\)\s*$", reason)
    return found.group(1) if found else None


def _table_refusal(ddb, table: str) -> tuple[str, str]:
    """DescribeTable's (code, message) for ``table``; a table that exists raises."""
    try:
        got = ddb.describe_table(TableName=table)["Table"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"table {table!r} exists with status {got['TableStatus']!r}")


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
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _left(ctx, cap: float) -> float:
    remaining = ctx.time_left()
    return cap if remaining is None else max(30.0, min(cap, remaining - 30.0))


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A global table's Arn is read-only: Fn::GetAtt returns the ARN DynamoDB assigned, and a
    template that sets Arn as a property is refused by the resource handler as an invalid request,
    so no table is created.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-dynamodb-globaltable.html
    """
    cfn = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    good_stack = ctx.unique_name("sim2real-xsvc-gtarn-ok-")
    bad_stack = ctx.unique_name("sim2real-xsvc-gtarn-set-")
    good_table = ctx.unique_name("sim2real-xsvc-gtarn-a-")
    bad_table = ctx.unique_name("sim2real-xsvc-gtarn-b-")

    ctx.on_cleanup(lambda: _drop_table(ddb, good_table))
    ctx.on_cleanup(lambda: _drop_stack(cfn, good_stack, _left(ctx, 600)))
    cfn.create_stack(StackName=good_stack, TemplateBody=_body(good_table, good_stack),
                     Tags=[{"Key": "sim2real", "Value": good_stack}])
    built = _settle(cfn, good_stack, _left(ctx, 600))
    assert built["StackStatus"] == "CREATE_COMPLETE", (
        f"the stack without Arn ended {built['StackStatus']!r}"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in built.get("Outputs", [])}
    table = ddb.describe_table(TableName=good_table)["Table"]
    assert outputs.get("CatalogArn") == table["TableArn"], (
        f"Fn::GetAtt Arn gave a value equal to DescribeTable's TableArn: "
        f"{outputs.get('CatalogArn') == table['TableArn']!r}"
    )
    assert outputs["CatalogArn"] == (
        f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{good_table}"
    ), "Fn::GetAtt Arn is not the table ARN of this Region, account and table name"
    assert outputs.get("CatalogId") == table["TableId"], (
        f"Fn::GetAtt TableId equals DescribeTable's TableId: "
        f"{outputs.get('CatalogId') == table['TableId']!r}"
    )

    claimed = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{bad_table}"
    ctx.on_cleanup(lambda: _drop_table(ddb, bad_table))
    ctx.on_cleanup(lambda: _drop_stack(cfn, bad_stack, _left(ctx, 600)))
    cfn.create_stack(StackName=bad_stack, TemplateBody=_body(bad_table, bad_stack, claimed),
                     Tags=[{"Key": "sim2real", "Value": bad_stack}])
    refused = _settle(cfn, bad_stack, _left(ctx, 600))
    assert refused["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"the stack setting Arn ended {refused['StackStatus']!r}; expected ROLLBACK_COMPLETE"
    )
    pages = cfn.get_paginator("describe_stack_events").paginate(StackName=bad_stack)
    events = [e for p in pages for e in p["StackEvents"] if e["LogicalResourceId"] == "Catalog"]
    statuses = [e["ResourceStatus"] for e in reversed(events)]
    assert statuses == ["CREATE_IN_PROGRESS", "CREATE_FAILED", "DELETE_COMPLETE"], (
        f"the Catalog resource went through {statuses!r}"
    )
    failed = next(e for e in events if e["ResourceStatus"] == "CREATE_FAILED")
    assert not failed.get("PhysicalResourceId"), (
        "the refused Catalog resource was assigned a physical resource id"
    )
    assert _handler_code(failed.get("ResourceStatusReason", "")) == "InvalidRequest", (
        f"the resource handler refused with code {_handler_code(failed.get('ResourceStatusReason', ''))!r}"
    )
    assert _table_refusal(ddb, bad_table) == (
        "ResourceNotFoundException", f"Requested resource not found: Table: {bad_table} not found"
    ), f"a table named {bad_table!r} was created although the template set its Arn"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
