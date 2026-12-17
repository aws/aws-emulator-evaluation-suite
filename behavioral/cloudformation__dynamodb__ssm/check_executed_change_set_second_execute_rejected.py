"""executed-change-set-second-execute-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "executed-change-set-second-execute-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "dynamodb", "ssm"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})


def _budget_s(ctx, cap, floor=60.0):
    """A wait bound: ``cap`` seconds, cut to what the runner leaves, never below ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _until(read, done, budget_s, what):
    """Read until ``done(value)``, pausing 2 s growing to 6 s; return the value."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {value!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 6.0)


def _status(cf, stack_id):
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _drop_stack(ctx, cf, stack_id):
    """Delete by StackId after any create in flight; raise unless DELETE_COMPLETE."""
    status = _status(cf, stack_id)
    if status == "DELETE_COMPLETE":
        return
    if status != "REVIEW_IN_PROGRESS":
        _until(lambda: _status(cf, stack_id), _SETTLED.__contains__,
               _budget_s(ctx, 300.0, floor=30.0), "stack before delete")
    cf.delete_stack(StackName=stack_id)
    status = _until(lambda: _status(cf, stack_id), {"DELETE_COMPLETE", "DELETE_FAILED"}.__contains__,
                    _budget_s(ctx, 300.0, floor=30.0), "stack delete")
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _expect_error(fn, want):
    """Assert ``fn()`` raises exactly ``want`` = (code, message); a success fails."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == want, f"expected {want!r}, got {got!r}"
        return
    raise AssertionError(f"expected {want!r} but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CREATE change set executes once; a second ExecuteChangeSet is refused.

    The stack stays CREATE_COMPLETE with its one table and its parameter unchanged.
    """
    cf = ctx.client("cloudformation")
    ddb = ctx.client("dynamodb")
    ssm = ctx.client("ssm")
    stack = ctx.unique_name("sim2real-xsvc-csx-")
    template = json.dumps({"Resources": {
        "Table": {"Type": "AWS::DynamoDB::Table", "Properties": {
            "TableName": f"{stack}-t",
            "BillingMode": "PAY_PER_REQUEST",
            "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
        }},
        "Param": {"Type": "AWS::SSM::Parameter", "Properties": {
            "Name": f"{stack}-p", "Type": "String", "Value": {"Ref": "Table"},
        }},
    }})

    made = {}
    ctx.on_cleanup(lambda: made.get("stack") and _drop_stack(ctx, cf, made["stack"]))
    resp = cf.create_change_set(StackName=stack, ChangeSetName="once", ChangeSetType="CREATE",
                                TemplateBody=template, Tags=[{"Key": "sim2real", "Value": stack}])
    made["stack"] = resp["StackId"]
    assert ":changeSet/once/" in resp["Id"], f"change set id {resp['Id']!r}"
    _until(lambda: cf.describe_change_set(ChangeSetName=resp["Id"])["Status"],
           {"CREATE_COMPLETE", "FAILED"}.__contains__, _budget_s(ctx, 120.0), "change set")

    # Positive control: the first execute deploys both resources.
    cf.execute_change_set(ChangeSetName=resp["Id"])
    status = _until(lambda: _status(cf, made["stack"]), _SETTLED.__contains__,
                    _budget_s(ctx, 300.0), "stack create")
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    before = ssm.get_parameter(Name=f"{stack}-p")["Parameter"]
    assert before["Value"] == f"{stack}-t", f"parameter holds {before['Value']!r}"
    executed = _until(lambda: cf.describe_change_set(ChangeSetName=resp["Id"])["ExecutionStatus"],
                      lambda s: s != "AVAILABLE", _budget_s(ctx, 60.0), "execution status")
    assert executed == "EXECUTE_COMPLETE", f"ExecutionStatus {executed!r}"

    _expect_error(lambda: cf.execute_change_set(ChangeSetName=resp["Id"]),
                  ("InvalidChangeSetStatus",
                   f"ChangeSet [{resp['Id']}] cannot be executed in its current execution "
                   "status of [EXECUTE_COMPLETE]"))

    # Nothing re-ran: same stack status, same table, same parameter version.
    assert _status(cf, made["stack"]) == "CREATE_COMPLETE", "stack left CREATE_COMPLETE"
    after = ssm.get_parameter(Name=f"{stack}-p")["Parameter"]
    assert (after["Version"], after["Value"]) == (before["Version"], before["Value"]), (
        f"parameter moved from v{before['Version']} to v{after['Version']}")
    table = ddb.describe_table(TableName=f"{stack}-t")["Table"]
    assert table["TableStatus"] == "ACTIVE", f"table {table['TableStatus']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
