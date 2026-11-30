"""cfn-secret-replica-region-added-by-stack-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'cfn-secret-replica-region-added-by-stack-update'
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
    """Adding ReplicaRegions to an existing AWS::SecretsManager::Secret updates it without
    interruption: same ARN, and the replica Region serves the value.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-secretsmanager-secret.html
    """
    cfn, sm = ctx.client("cloudformation"), ctx.client("secretsmanager")
    replica_region = "us-east-2" if ctx.region != "us-east-2" else "us-west-2"
    sm2 = ctx.client("secretsmanager", region=replica_region)
    stack = ctx.unique_name("sim2real-behav-cfnrepl-")
    props = {"SecretString": "replicated-value"}
    template = {"Resources": {"AppSecret": {"Type": "AWS::SecretsManager::Secret", "Properties": props}},
                "Outputs": {"Arn": {"Value": {"Ref": "AppSecret"}}}}
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(_delete_stack(cfn, stack))
    st = _settle(cfn, stack)
    assert st["StackStatus"] == "CREATE_COMPLETE", f"stack ended {st['StackStatus']}: {_failure_reasons(cfn, stack)!r}"
    arn = {o["OutputKey"]: o["OutputValue"] for o in st["Outputs"]}["Arn"]

    props["ReplicaRegions"] = [{"Region": replica_region}]
    cfn.update_stack(StackName=stack, TemplateBody=json.dumps(template))
    st = _settle(cfn, stack)
    assert st["StackStatus"] == "UPDATE_COMPLETE", (
        f"adding ReplicaRegions ended {st['StackStatus']}: {_failure_reasons(cfn, stack)!r}"
    )
    assert {o["OutputKey"]: o["OutputValue"] for o in st["Outputs"]}["Arn"] == arn, "the secret was replaced"
    deadline = time.monotonic() + 120
    while True:
        status = sm.describe_secret(SecretId=arn).get("ReplicationStatus", [])
        if [s.get("Status") for s in status] == ["InSync"] or time.monotonic() > deadline:
            break
        time.sleep(3)
    assert [(s.get("Region"), s.get("Status")) for s in status] == [(replica_region, "InSync")], (
        f"the primary's ReplicationStatus was {status!r}"
    )
    name = arn.split(":secret:", 1)[1].rsplit("-", 1)[0]
    value = sm2.get_secret_value(SecretId=name)["SecretString"]
    assert value == "replicated-value", f"the replica served {value!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
