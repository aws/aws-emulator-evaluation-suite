"""delete-stack-instances-operation-id-replay-is-idempotent."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-stack-instances-operation-id-replay-is-idempotent"
GROUP = "stacksets"
SERVICES = ["cloudformation"]

_TEMPLATE = json.dumps({"Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}})
_OP_DONE = {"SUCCEEDED", "FAILED", "STOPPED"}
_OP_ID = r"^[a-zA-Z0-9][-a-zA-Z0-9]*$"


def _wait_left(ctx, cap_s: float) -> float:
    """A wait's length: cap_s, held under the run's remaining time with a 10 s floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 30.0))


def _operation_end(ctx, cfn, set_name: str, op_id: str, cap_s: float = 180.0) -> str:
    """Poll one StackSet operation until it ends; return its final status."""
    deadline = time.monotonic() + _wait_left(ctx, cap_s)
    while True:
        status = cfn.describe_stack_set_operation(StackSetName=set_name, OperationId=op_id)[
            "StackSetOperation"]["Status"]
        if status in _OP_DONE:
            return status
        if time.monotonic() >= deadline:
            raise AssertionError(f"operation still {status!r} when the wait ended")
        time.sleep(2)


def _refusal(fn):
    """(code, message, HTTP status) of the ClientError fn raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _instances(cfn, set_name: str) -> list:
    pages = cfn.get_paginator("list_stack_instances").paginate(StackSetName=set_name)
    return [s for p in pages for s in p["Summaries"]]


def _operations(cfn, set_name: str) -> list:
    pages = cfn.get_paginator("list_stack_set_operations").paginate(StackSetName=set_name)
    return [o for p in pages for o in p["Summaries"]]


def _drop_role(iam, role: str, policy: str) -> None:
    """Remove the inline policy, then the role; a role already gone is fine."""
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _make_role(ctx, iam, role: str, trust: dict, policy: dict) -> str:
    """Create a role with one inline policy; a just-created principal in the trust is retried."""
    for attempt in range(8):
        try:
            arn = iam.create_role(
                RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["Role"]["Arn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "MalformedPolicyDocument" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r, "inline"))
    iam.put_role_policy(RoleName=role, PolicyName="inline", PolicyDocument=json.dumps(policy))
    return arn


def _drop_instances(ctx, cfn, set_name: str, account: str) -> None:
    """Delete any stack instance still in the set and wait for that operation to end."""
    if not _instances(cfn, set_name):
        return
    op = cfn.delete_stack_instances(
        StackSetName=set_name, Accounts=[account], Regions=[ctx.region], RetainStacks=False,
    )["OperationId"]
    status = _operation_end(ctx, cfn, set_name, op, cap_s=120.0)
    if status != "SUCCEEDED":
        raise AssertionError(f"stack instance teardown ended {status!r}")


def _drop_set(cfn, set_name: str) -> None:
    try:
        cfn.delete_stack_set(StackSetName=set_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StackSetNotFoundException":
            raise


@tags("axis:happy-path", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Replaying DeleteStackInstances with its OperationId returns that operation and starts no
    second one; the same OperationId with RetainStacks changed is refused as already existing."""
    cfn = ctx.client("cloudformation")
    iam = ctx.client("iam")
    account = ctx.account
    set_name = ctx.unique_name("sim2real-cfn-dsiop-")
    admin_name = ctx.unique_name("sim2real-cfn-dsiop-adm-")
    exec_name = ctx.unique_name("sim2real-cfn-dsiop-run-")
    exec_arn = f"arn:aws:iam::{account}:role/{exec_name}"

    admin_arn = _make_role(
        ctx, iam, admin_name,
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                  "Principal": {"Service": "cloudformation.amazonaws.com"}}]},
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                  "Resource": exec_arn}]},
    )
    _make_role(
        ctx, iam, exec_name,
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                  "Principal": {"AWS": admin_arn}}]},
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "cloudformation:*",
                                                  "Resource": "*"}]},
    )

    cfn.create_stack_set(
        StackSetName=set_name, TemplateBody=_TEMPLATE, PermissionModel="SELF_MANAGED",
        AdministrationRoleARN=admin_arn, ExecutionRoleName=exec_name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=set_name: _drop_set(cfn, n))
    ctx.on_cleanup(lambda n=set_name: _drop_instances(ctx, cfn, n, account))

    # New roles can take a moment before CloudFormation can assume them; a failed create is retried.
    for attempt in range(6):
        create_op = cfn.create_stack_instances(
            StackSetName=set_name, Accounts=[account], Regions=[ctx.region],
        )["OperationId"]
        assert re.fullmatch(_OP_ID, create_op), f"CreateStackInstances OperationId {create_op!r}"
        created = _operation_end(ctx, cfn, set_name, create_op)
        if created == "SUCCEEDED":
            break
        time.sleep(min(2 ** (attempt + 1), 16))
    assert created == "SUCCEEDED", f"CreateStackInstances operation ended {created!r}"
    live = _instances(cfn, set_name)
    assert [(s["Account"] == account, s["Region"]) for s in live] == [(True, ctx.region)], live
    stack_id = live[0]["StackId"]
    stack_shape = rf"^arn:aws:cloudformation:{ctx.region}:{account}:stack/StackSet-{set_name}-[-0-9a-f]+/[-0-9a-f]{{36}}$"
    assert re.fullmatch(stack_shape, stack_id), f"instance StackId {stack_id!r} has an unexpected shape"
    assert cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "CREATE_COMPLETE"

    op_id = ctx.unique_name("dsi-")
    request = dict(StackSetName=set_name, Accounts=[account], Regions=[ctx.region],
                   RetainStacks=False, OperationId=op_id)
    first = cfn.delete_stack_instances(**request)["OperationId"]
    assert first == op_id, f"DeleteStackInstances answered OperationId {first!r}, sent {op_id!r}"
    replay = cfn.delete_stack_instances(**request)["OperationId"]
    assert replay == op_id, f"the identical replay answered OperationId {replay!r}"

    ended = _operation_end(ctx, cfn, set_name, op_id)
    assert ended == "SUCCEEDED", f"the delete operation ended {ended!r}"
    deletes = [o["OperationId"] for o in _operations(cfn, set_name) if o["Action"] == "DELETE"]
    assert deletes == [op_id], f"expected exactly one DELETE operation, listed {len(deletes)}"
    remaining = _instances(cfn, set_name)
    assert remaining == [], f"stack instances left after the delete: {remaining!r}"
    gone = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert gone == "DELETE_COMPLETE", f"the instance's stack reads {gone!r}"

    got = _refusal(lambda: cfn.delete_stack_instances(**{**request, "RetainStacks": True}))
    expected = ("OperationIdAlreadyExistsException", f"Operation with Id {op_id} already exists", 409)
    assert got == expected, f"expected {expected!r}, got {got!r}"
    after = [o["OperationId"] for o in _operations(cfn, set_name) if o["Action"] == "DELETE"]
    assert after == [op_id], f"the refused reuse listed {len(after)} DELETE operations"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
