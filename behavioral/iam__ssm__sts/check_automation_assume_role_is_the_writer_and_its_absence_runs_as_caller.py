"""automation-assume-role-is-the-writer-and-its-absence-runs-as-caller."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-assume-role-is-the-writer-and-its-absence-runs-as-caller"
GROUP = "iam-authorization"
SERVICES = ["iam", "ssm", "sts"]

_TERMINAL = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithFailure"}


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _runbook(role_param: bool) -> str:
    """An Automation runbook whose one step writes the parameter it is given."""
    doc = {
        "schemaVersion": "0.3",
        "description": "Writes one String parameter.",
        "parameters": {
            "Target": {"type": "String"},
            "Stamp": {"type": "String"},
        },
        "mainSteps": [{
            "name": "write",
            "action": "aws:executeAwsApi",
            "inputs": {
                "Service": "ssm",
                "Api": "PutParameter",
                "Name": "{{Target}}",
                "Value": "{{Stamp}}",
                "Type": "String",
                "Overwrite": True,
            },
        }],
    }
    if role_param:
        doc["assumeRole"] = "{{AutomationAssumeRole}}"
        doc["parameters"]["AutomationAssumeRole"] = {"type": "String"}
    return json.dumps(doc)


def _wait_terminal(ssm, execution_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        ex = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"]
        if ex["AutomationExecutionStatus"] in _TERMINAL:
            return ex
        if time.monotonic() > deadline:
            raise AssertionError(
                f"automation still {ex['AutomationExecutionStatus']!r} after {budget_s}s")
        time.sleep(2)


def _writer(ssm, name: str) -> tuple[str, str]:
    pages = ssm.get_paginator("describe_parameters").paginate(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": [name]}])
    found = [p for page in pages for p in page["Parameters"]]
    assert len(found) == 1, f"DescribeParameters found {len(found)} entries for the parameter"
    value = ssm.get_parameter(Name=name)["Parameter"]["Value"]
    return value, found[0]["LastModifiedUser"]


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An Automation runbook's step acts as the AutomationAssumeRole it is handed, which becomes
    the parameter's LastModifiedUser; with no assume role the same step acts as the caller.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-setup.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    ssm = ctx.client("ssm")
    caller = sts.get_caller_identity()["Arn"]

    target = "/" + ctx.unique_name("sim2real-xsvc-autorole") + "/written"
    ssm.put_parameter(Name=target, Value="seed", Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=target), "ParameterNotFound"))
    target_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter{target}"

    role = ctx.unique_name("sim2real-xsvc-autorole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "ssm.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="write-one", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "ssm:PutParameter", "Resource": target_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="write-one"), "NoSuchEntity"))

    with_role = ctx.unique_name("sim2real-xsvc-rb-role-")
    ssm.create_document(Name=with_role, Content=_runbook(True), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=with_role), "InvalidDocument"))
    as_caller = ctx.unique_name("sim2real-xsvc-rb-self-")
    ssm.create_document(Name=as_caller, Content=_runbook(False), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=as_caller), "InvalidDocument"))

    # fixed-wait: a new role's trust for a service principal exposes no readiness signal.
    time.sleep(10)

    stamp = ctx.unique_name("by-role-")
    started = ssm.start_automation_execution(
        DocumentName=with_role,
        Parameters={"Target": [target], "Stamp": [stamp], "AutomationAssumeRole": [role_arn]})
    ex = _wait_terminal(ssm, started["AutomationExecutionId"], min(180.0, ctx.time_left() or 180.0))
    assert ex["AutomationExecutionStatus"] == "Success", (
        f"the runbook with an assume role ended {ex['AutomationExecutionStatus']!r}: "
        f"{ex.get('FailureMessage')!r}")
    value, writer = _writer(ssm, target)
    assert value == stamp, f"the runbook's step left value {value!r}, expected its stamp"
    session = f"Automation-{ex['AutomationExecutionId']}"
    want = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session}"
    assert writer == want, (
        f"LastModifiedUser after the role-run step was {writer!r}, expected the role session")

    stamp = ctx.unique_name("by-caller-")
    started = ssm.start_automation_execution(
        DocumentName=as_caller, Parameters={"Target": [target], "Stamp": [stamp]})
    ex = _wait_terminal(ssm, started["AutomationExecutionId"], min(180.0, ctx.time_left() or 180.0))
    assert ex["AutomationExecutionStatus"] == "Success", (
        f"the runbook with no assume role ended {ex['AutomationExecutionStatus']!r}: "
        f"{ex.get('FailureMessage')!r}")
    value, writer = _writer(ssm, target)
    assert value == stamp, f"the caller-run step left value {value!r}, expected its stamp"
    assert writer == caller, (
        f"LastModifiedUser after the caller-run step was {writer!r}, expected the caller")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
