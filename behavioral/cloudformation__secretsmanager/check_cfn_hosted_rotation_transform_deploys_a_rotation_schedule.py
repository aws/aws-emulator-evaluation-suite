"""cfn-hosted-rotation-transform-deploys-a-rotation-schedule."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'cfn-hosted-rotation-transform-deploys-a-rotation-schedule'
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
    """A template using the AWS::SecretsManager transform with HostedRotationLambda deploys and turns
    rotation on for the secret, naming the function the transform created.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/transform-aws-secretsmanager.html
    """
    cfn, sm = ctx.client("cloudformation"), ctx.client("secretsmanager")
    stack = ctx.unique_name("sim2real-behav-hosted-")
    template = {
        "Transform": "AWS::SecretsManager-2024-09-16",
        "Resources": {
            "AppSecret": {"Type": "AWS::SecretsManager::Secret", "Properties": {
                "GenerateSecretString": {"SecretStringTemplate": json.dumps({"username": "app"}),
                                         "GenerateStringKey": "password", "ExcludePunctuation": True}}},
            "Rotation": {"Type": "AWS::SecretsManager::RotationSchedule", "Properties": {
                "SecretId": {"Ref": "AppSecret"},
                "HostedRotationLambda": {"RotationType": "PostgreSQLSingleUser",
                                         "RotationLambdaName": stack + "-rot"},
                "RotateImmediatelyOnUpdate": False,
                "RotationRules": {"AutomaticallyAfterDays": 30}}},
        },
        "Outputs": {"Arn": {"Value": {"Ref": "AppSecret"}}},
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template),
                     Capabilities=["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM", "CAPABILITY_AUTO_EXPAND"])
    ctx.on_cleanup(_delete_stack(cfn, stack))
    st = _settle(cfn, stack, budget_s=600.0)
    assert st["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {st['StackStatus']} ({st.get('StackStatusReason')!r}): {_failure_reasons(cfn, stack)!r}"
    )
    arn = {o["OutputKey"]: o["OutputValue"] for o in st["Outputs"]}["Arn"]
    desc = sm.describe_secret(SecretId=arn)
    assert desc.get("RotationEnabled") is True, f"rotation was not turned on: {desc.get('RotationEnabled')!r}"
    assert desc.get("RotationLambdaARN", "").endswith(f":function:{stack}-rot"), (
        f"rotation must use the hosted function, got {desc.get('RotationLambdaARN')!r}"
    )
    assert desc.get("RotationRules", {}).get("AutomaticallyAfterDays") == 30, (
        f"rotation rules were {desc.get('RotationRules')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
