"""ssm-automation-execute-aws-api-reaches-ec2-iam-and-sts."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ssm-automation-execute-aws-api-reaches-ec2-iam-and-sts"
GROUP = "automation"
SERVICES = ['ec2', 'iam', 'ssm', 'sts']

_DONE = ("Success", "Failed", "TimedOut", "Cancelled")


def _automation_document(ctx, ssm, steps, parameters=None):
    """Create an Automation document from ``steps`` and register its deletion."""
    name = ctx.unique_name("sim2real-behav-auto-")
    content = {"schemaVersion": "0.3", "mainSteps": steps}
    if parameters:
        content["parameters"] = parameters
    ssm.create_document(Name=name, DocumentType="Automation", Content=json.dumps(content))
    ctx.on_cleanup(lambda: ssm.delete_document(Name=name))
    return name


def _finished(ssm, execution_id, timeout_s=120):
    deadline = time.monotonic() + timeout_s
    while True:
        ex = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
        if ex["AutomationExecutionStatus"] in _DONE:
            return ex
        if time.monotonic() >= deadline:
            raise AssertionError(f"automation {execution_id} still {ex['AutomationExecutionStatus']!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """aws:executeAwsApi reaches EC2, IAM and STS: DescribeVpcs on a VPC made here, GetRole on a
    role made here, and GetCallerIdentity all succeed, and their selected outputs match direct reads.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-executeAwsApi.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    vpc_id = ctx.network().vpc_id
    role = ctx.unique_name("sim2real-behav-autoapi-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ssm.amazonaws.com"}, "Action": "sts:AssumeRole"}]}))
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    doc = _automation_document(ctx, ssm, [
        {"name": "vpcs", "action": "aws:executeAwsApi",
         "inputs": {"Service": "ec2", "Api": "DescribeVpcs", "VpcIds": [vpc_id]},
         "outputs": [{"Name": "First", "Selector": "$.Vpcs[0].VpcId", "Type": "String"}]},
        {"name": "role", "action": "aws:executeAwsApi",
         "inputs": {"Service": "iam", "Api": "GetRole", "RoleName": role},
         "outputs": [{"Name": "Arn", "Selector": "$.Role.Arn", "Type": "String"}]},
        {"name": "who", "action": "aws:executeAwsApi", "inputs": {"Service": "sts", "Api": "GetCallerIdentity"},
         "outputs": [{"Name": "Account", "Selector": "$.Account", "Type": "String"}]},
    ])
    ex = _finished(ssm, ssm.start_automation_execution(DocumentName=doc)["AutomationExecutionId"])
    assert ex["AutomationExecutionStatus"] == "Success", (
        f"the automation ended {ex['AutomationExecutionStatus']!r}: {ex.get('FailureMessage')!r}"
    )
    outs = {s["StepName"]: s.get("Outputs", {}) for s in ex["StepExecutions"]}
    assert outs["role"]["Arn"] == [iam.get_role(RoleName=role)["Role"]["Arn"]], f"outputs were {outs!r}"
    assert outs["who"]["Account"] == [ctx.account], f"outputs were {outs!r}"
    assert outs["vpcs"]["First"] == [vpc_id], f"outputs were {outs!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
