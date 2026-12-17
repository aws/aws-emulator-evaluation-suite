"""create-stack-instances-identical-replay-starts-no-second-operation."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stack-instances-identical-replay-starts-no-second-operation"
GROUP = "idempotency"
SERVICES = ["cloudformation"]

_BODY = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Beacon": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
})
_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED")


def _make_role(iam, name, trust, policy, ctx):
    # A trust policy naming a role created moments ago is refused until IAM sees that role.
    for attempt in range(8):
        try:
            arn = iam.create_role(
                RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["Role"]["Arn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "MalformedPolicyDocument" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _drop_role(iam, name))
    iam.put_role_policy(RoleName=name, PolicyName="stackset-access", PolicyDocument=json.dumps(policy))
    return arn


def _drop_role(iam, name):
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="stackset-access")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _op_end(cfn, set_name, op_id, ctx):
    budget = min(600.0, max(60.0, (ctx.time_left() or 600.0) - 90.0))
    deadline = time.monotonic() + budget
    while True:
        status = cfn.describe_stack_set_operation(
            StackSetName=set_name, OperationId=op_id)["StackSetOperation"]["Status"]
        if status in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack set operation still {status!r} after {budget:.0f}s")
        time.sleep(2)


def _operations(cfn, set_name):
    out, token = [], None
    for _ in range(50):
        req = {"StackSetName": set_name}
        if token:
            req["NextToken"] = token
        resp = cfn.list_stack_set_operations(**req)
        out.extend(resp["Summaries"])
        token = resp.get("NextToken")
        if not token:
            return out
    raise AssertionError("ListStackSetOperations kept issuing NextToken past 50 pages")


def _instances(cfn, set_name):
    return cfn.list_stack_instances(StackSetName=set_name)["Summaries"]


def _drop_instances(cfn, set_name, account, region, ctx):
    if not _instances(cfn, set_name):
        return
    op = cfn.delete_stack_instances(
        StackSetName=set_name, Accounts=[account], Regions=[region], RetainStacks=False,
    )["OperationId"]
    end = _op_end(cfn, set_name, op, ctx)
    if end != "SUCCEEDED":
        raise AssertionError(f"instance teardown operation ended {end!r}")


def _drop_set(cfn, set_name):
    try:
        cfn.delete_stack_set(StackSetName=set_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StackSetNotFoundException":
            raise


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Resending CreateStackInstances with the same OperationId and identical parameters, during and
    after the operation, answers that OperationId and starts no second one: one CREATE, one instance
    whose stack is CREATE_COMPLETE, and deleting that instance leaves none and its stack DELETE_COMPLETE.
    """
    cfn = ctx.client("cloudformation")
    iam = ctx.client("iam")
    account, region = ctx.account, ctx.region
    admin_name = ctx.unique_name("sim2real-ssadm-")
    exec_name = ctx.unique_name("sim2real-ssexe-")
    set_name = ctx.unique_name("sim2real-ssidem-")

    admin_arn = _make_role(
        iam, admin_name,
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
         "Principal": {"Service": "cloudformation.amazonaws.com"}}]},
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
         "Resource": f"arn:aws:iam::{account}:role/{exec_name}"}]},
        ctx,
    )
    _make_role(
        iam, exec_name,
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
         "Principal": {"AWS": admin_arn}}]},
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "cloudformation:*",
         "Resource": f"arn:aws:cloudformation:{region}:{account}:stack/StackSet-{set_name}-*"}]},
        ctx,
    )
    # fixed-wait: IAM exposes no condition that says a new role is assumable by the service.
    time.sleep(12)

    cfn.create_stack_set(
        StackSetName=set_name, TemplateBody=_BODY, PermissionModel="SELF_MANAGED",
        AdministrationRoleARN=admin_arn, ExecutionRoleName=exec_name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_set(cfn, set_name))
    ctx.on_cleanup(lambda: _drop_instances(cfn, set_name, account, region, ctx))

    op_id = str(uuid.uuid4())
    request = dict(StackSetName=set_name, Accounts=[account], Regions=[region], OperationId=op_id)
    first = cfn.create_stack_instances(**request)["OperationId"]
    assert first == op_id, f"CreateStackInstances answered OperationId {first!r}, sent {op_id!r}"
    replay = cfn.create_stack_instances(**request)["OperationId"]
    assert replay == op_id, f"the identical resend answered OperationId {replay!r}, sent {op_id!r}"

    ended = _op_end(cfn, set_name, op_id, ctx)
    assert ended == "SUCCEEDED", f"the create operation ended {ended!r}"
    late = cfn.create_stack_instances(**request)["OperationId"]
    assert late == op_id, f"a resend after the operation ended answered {late!r}, sent {op_id!r}"

    creates = [o["OperationId"] for o in _operations(cfn, set_name) if o["Action"] == "CREATE"]
    assert creates == [op_id], f"expected the one CREATE operation sent, listed {len(creates)}"
    live = _instances(cfn, set_name)
    assert [(i["Account"] == account, i["Region"], i["Status"]) for i in live] == [(True, region, "CURRENT")], (
        f"expected one CURRENT instance in this account and {region}, got "
        f"{[(i['Region'], i['Status']) for i in live]!r}"
    )
    stack = cfn.describe_stacks(StackName=live[0]["StackId"])["Stacks"][0]
    assert stack["StackStatus"] == "CREATE_COMPLETE", f"the instance stack reads {stack['StackStatus']!r}"

    _drop_instances(cfn, set_name, account, region, ctx)
    left = _instances(cfn, set_name)
    assert left == [], f"{len(left)} stack instance(s) remain after the delete operation"
    gone = cfn.describe_stacks(StackName=live[0]["StackId"])["Stacks"][0]["StackStatus"]
    assert gone == "DELETE_COMPLETE", f"the instance stack reads {gone!r} after the delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
