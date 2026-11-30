"""deploy-gsi-contributor-insights-specification-enables-index-insights."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-gsi-contributor-insights-specification-enables-index-insights"
GROUP = "deploy"
SERVICES = ["cloudformation", "dynamodb"]


def _wait(cf, stack_id: str, budget_s: float = 600.0) -> dict:
    """The stack once it leaves every *_IN_PROGRESS state."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(4)


def _delete_stack(cf, stack_id: str):
    """A cleanup that deletes the stack and raises unless it reaches DELETE_COMPLETE."""

    def run_delete() -> None:
        cf.delete_stack(StackName=stack_id)
        status = _wait(cf, stack_id)["StackStatus"]
        if status != "DELETE_COMPLETE":
            raise AssertionError(f"stack delete ended {status!r}")

    return run_delete


def _failure_reasons(cf, stack_id: str) -> list:
    reasons = []
    for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        reasons += [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                    for e in page["StackEvents"] if e["ResourceStatus"].endswith("_FAILED")]
    return reasons


def _template(name: str) -> str:
    """An on-demand table whose GSI enables Contributor Insights and whose table does not."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Table": {"Type": "AWS::DynamoDB::Table", "Properties": {
            "TableName": name,
            "BillingMode": "PAY_PER_REQUEST",
            "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"},
                                     {"AttributeName": "g", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
            "GlobalSecondaryIndexes": [{
                "IndexName": "by-g",
                "KeySchema": [{"AttributeName": "g", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "KEYS_ONLY"},
                "ContributorInsightsSpecification": {"Enabled": True},
            }],
            "Tags": [{"Key": "sim2real", "Value": name}],
        }}},
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A GlobalSecondaryIndexes entry's ContributorInsightsSpecification Enabled=true turns on
    Contributor Insights for that index, while the table itself stays DISABLED.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-dynamodb-table-globalsecondaryindex.html
    """
    cf = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-deploy-gsici-")
    stack_id = cf.create_stack(StackName=name, TemplateBody=_template(name))["StackId"]
    ctx.on_cleanup(_delete_stack(cf, stack_id))
    stack = _wait(cf, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {stack['StackStatus']!r}: {_failure_reasons(cf, stack_id)!r}"
    )

    deadline = time.monotonic() + 180
    status = None
    while time.monotonic() < deadline:
        status = ddb.describe_contributor_insights(TableName=name, IndexName="by-g")[
            "ContributorInsightsStatus"]
        if status != "ENABLING":
            break
        time.sleep(3)
    assert status == "ENABLED", f"the index's ContributorInsightsStatus is {status!r}, expected ENABLED"
    table_status = ddb.describe_contributor_insights(TableName=name)["ContributorInsightsStatus"]
    assert table_status == "DISABLED", (
        f"the table's ContributorInsightsStatus is {table_status!r}; only the index enabled it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
