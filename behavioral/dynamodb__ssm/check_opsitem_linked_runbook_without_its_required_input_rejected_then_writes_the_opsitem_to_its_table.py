"""opsitem-linked-runbook-without-its-required-input-rejected-then-writes-the-opsitem-to-its-table."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "opsitem-linked-runbook-without-its-required-input-rejected-then-writes-the-opsitem-to-its-table"
GROUP = "opscenter"
SERVICES = ["dynamodb", "ssm"]

_TERMINAL = {"Success", "Failed", "Cancelled", "TimedOut", "CompletedWithFailure"}
_RUNBOOK = json.dumps({
    "schemaVersion": "0.3",
    "description": "Records an OpsItem id as an item of a table.",
    "parameters": {"TableName": {"type": "String"}, "OpsItemId": {"type": "String"}},
    "mainSteps": [{
        "name": "recordOpsItem",
        "action": "aws:executeAwsApi",
        "inputs": {
            "Service": "dynamodb",
            "Api": "PutItem",
            "TableName": "{{ TableName }}",
            "Item": {"pk": {"S": "{{ OpsItemId }}"}},
        },
    }],
})


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {got!r}")


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _wait_for(ctx, read, done, what: str, cap_s: float):
    left = ctx.time_left()
    limit = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    end = time.monotonic() + limit
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what}: last read {value!r} after {limit:.0f}s")
        time.sleep(2)


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25})


def _items(ddb, table: str) -> list:
    return ddb.scan(TableName=table, ConsistentRead=True).get("Items", [])


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """The runbook an OpsItem names under /aws/automations, started without a required input, is
    refused and writes nothing; given the input, it records the OpsItem in the table it names.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/OpsCenter-creating-OpsItems-CLI.html
    """
    ssm, ddb = ctx.client("ssm"), ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-xsvc-opsrec-")
    runbook = ctx.unique_name("sim2real-xsvc-opsrun-")

    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 30})

    ssm.create_document(
        Name=runbook, Content=_RUNBOOK, DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(lambda: ssm.delete_document(Name=runbook), "InvalidDocument"))
    status = _wait_for(
        ctx, lambda: ssm.describe_document(Name=runbook)["Document"]["Status"],
        lambda s: s in ("Active", "Failed"), f"runbook {runbook} status", 120.0,
    )
    assert status == "Active", f"runbook {runbook} ended {status!r}"

    ops_id = ssm.create_ops_item(
        Title=f"{table} needs attention", Description="Record this OpsItem in its table.",
        Source="sim2real", Priority=3,
        OperationalData={
            "/aws/resources": {"Type": "SearchableString", "Value": json.dumps([{"arn": table_arn}])},
            "/aws/automations": {"Type": "SearchableString", "Value": json.dumps(
                [{"automationId": runbook, "automationType": "AWS::SSM::Automation"}])},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["OpsItemId"]
    ctx.on_cleanup(_gone_ok(lambda: ssm.delete_ops_item(OpsItemId=ops_id),
                            "OpsItemNotFoundException"))

    data = ssm.get_ops_item(OpsItemId=ops_id)["OpsItem"]["OperationalData"]
    automations = json.loads(data["/aws/automations"]["Value"])
    resources = json.loads(data["/aws/resources"]["Value"])
    assert [(a["automationId"], a["automationType"]) for a in automations] == [
        (runbook, "AWS::SSM::Automation")], f"/aws/automations read back as {automations!r}"
    assert [r["arn"] for r in resources] == [table_arn], f"/aws/resources read back {resources!r}"
    linked = automations[0]["automationId"]
    resource = resources[0]["arn"].split(":", 5)[5]
    assert resource == f"table/{table}", f"the related resource names {resource!r}"
    target = resource.removeprefix("table/")

    got = _refusal(lambda: ssm.start_automation_execution(
        DocumentName=linked, Parameters={"TableName": [target]}))
    assert got == ("InvalidAutomationExecutionParametersException",
                   "Missing required parameter: OpsItemId in user inputs."), (
        f"starting the linked runbook without OpsItemId answered {got!r}"
    )
    assert _items(ddb, target) == [], f"the refused start wrote {_items(ddb, target)!r}"

    execution = ssm.start_automation_execution(
        DocumentName=linked, Parameters={"TableName": [target], "OpsItemId": [ops_id]},
    )["AutomationExecutionId"]
    final = _wait_for(
        ctx, lambda: ssm.get_automation_execution(AutomationExecutionId=execution)["AutomationExecution"],
        lambda e: e["AutomationExecutionStatus"] in _TERMINAL, "automation execution", 240.0,
    )
    assert final["AutomationExecutionStatus"] == "Success", (
        f"the linked runbook ended {final['AutomationExecutionStatus']!r}: {final.get('FailureMessage')!r}"
    )
    items = _items(ddb, target)
    assert items == [{"pk": {"S": ops_id}}], (
        f"the table holds {len(items)} item(s) {items!r}, expected exactly the OpsItem id"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
