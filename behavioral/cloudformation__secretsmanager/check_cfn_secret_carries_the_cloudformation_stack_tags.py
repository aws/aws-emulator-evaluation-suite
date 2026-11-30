"""cfn-secret-carries-the-cloudformation-stack-tags."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'cfn-secret-carries-the-cloudformation-stack-tags'
GROUP = 'deploy'
SERVICES = ['cloudformation', 'secretsmanager']


def _settle(cfn, stack, *, budget_s=300.0):
    """Poll DescribeStacks until the stack leaves *_IN_PROGRESS; returns the stack."""
    deadline = time.monotonic() + budget_s
    while True:
        st = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if not st["StackStatus"].endswith("_IN_PROGRESS"):
            return st
        assert time.monotonic() < deadline, f"stack {stack} still {st['StackStatus']} after {budget_s}s"
        time.sleep(3)


def _delete_stack(cfn, stack):
    def run_undo() -> None:
        try:
            cfn.delete_stack(StackName=stack)
            cfn.get_waiter("stack_delete_complete").wait(StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 300})
        except ClientError as exc:
            if "does not exist" not in exc.response["Error"].get("Message", ""):
                raise
    return run_undo


def _failure_reasons(cfn, stack):
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in cfn.describe_stack_events(StackName=stack)["StackEvents"]
            if e["ResourceStatus"].endswith("_FAILED")]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A secret CloudFormation creates carries the stack-level tags, including the automatic
    aws:cloudformation:stack-name, stack-id and logical-id tags, so ListSecrets can find it by stack.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-secretsmanager-secret.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-resource-tags.html
    """
    cfn, sm = ctx.client("cloudformation"), ctx.client("secretsmanager")
    stack = ctx.unique_name("sim2real-behav-cfntags-")
    template = {"Resources": {"AppSecret": {"Type": "AWS::SecretsManager::Secret",
                                            "Properties": {"SecretString": "value"}}},
                "Outputs": {"Arn": {"Value": {"Ref": "AppSecret"}}}}
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template),
                     Tags=[{"Key": "CostCenter", "Value": "42"}])
    ctx.on_cleanup(_delete_stack(cfn, stack))
    st = _settle(cfn, stack)
    assert st["StackStatus"] == "CREATE_COMPLETE", f"stack ended {st['StackStatus']}: {_failure_reasons(cfn, stack)!r}"
    arn = {o["OutputKey"]: o["OutputValue"] for o in st["Outputs"]}["Arn"]

    secret_tags = {t["Key"]: t["Value"] for t in sm.describe_secret(SecretId=arn).get("Tags", [])}
    assert secret_tags.get("CostCenter") == "42", f"the user stack tag was not attached: {secret_tags!r}"
    expected = {"aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": st["StackId"],
                "aws:cloudformation:logical-id": "AppSecret"}
    got = {k: secret_tags.get(k) for k in expected}
    assert got == expected, f"the automatic stack tags on the secret were {got!r}, expected {expected!r}"

    listed = [s["ARN"] for page in sm.get_paginator("list_secrets").paginate(
        Filters=[{"Key": "tag-key", "Values": ["aws:cloudformation:stack-name"]},
                 {"Key": "tag-value", "Values": [stack]}]) for s in page["SecretList"]]
    assert listed == [arn], f"ListSecrets by the stack-name tag returned {listed!r}, expected [{arn!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
