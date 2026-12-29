"""deploy-stackset-delete-instance-of-termination-protected-stack-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stackset-delete-instance-of-termination-protected-stack-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "iam"]

_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED")
_ONE_AT_A_TIME = {"FailureToleranceCount": 0, "MaxConcurrentCount": 1}
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, seconds):
    left = ctx.time_left()
    return time.monotonic() + (seconds if left is None else max(5.0, min(seconds, left - 60.0)))


def _role(ctx, iam, name, trust_statement, grants):
    """Role ``name`` with ``trust_statement`` and one inline policy of ``grants``."""
    doc = {"Version": "2012-10-17",
           "Statement": [dict(trust_statement, Effect="Allow", Action="sts:AssumeRole")]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="stack-set-grant", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [dict(g, Effect="Allow") for g in grants],
    }))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="stack-set-grant"),
        "NoSuchEntity"))
    return arn


def _finished(ctx, cf, stack_set, op_id):
    """DescribeStackSetOperation once the operation is terminal."""
    stop = _cap(ctx, 600.0)
    while True:
        op = cf.describe_stack_set_operation(StackSetName=stack_set,
                                             OperationId=op_id)["StackSetOperation"]
        if op["Status"] in _TERMINAL:
            return op
        if time.monotonic() > stop:
            raise AssertionError(f"the {op['Action']} operation is still {op['Status']!r}")
        time.sleep(2)


def _result_statuses(cf, stack_set, op_id):
    return [(r["Account"], r["Region"], r["Status"])
            for page in cf.get_paginator("list_stack_set_operation_results").paginate(
                StackSetName=stack_set, OperationId=op_id)
            for r in page["Summaries"]]


def _deploy_instance(ctx, cf, stack_set, tries=4):
    """CreateStackInstances here, run again under a new operation while new roles propagate."""
    for n in range(tries):
        op_id = cf.create_stack_instances(StackSetName=stack_set, Accounts=[ctx.account],
                                          Regions=[ctx.region],
                                          OperationPreferences=_ONE_AT_A_TIME)["OperationId"]
        if _finished(ctx, cf, stack_set, op_id)["Status"] == "SUCCEEDED" or n == tries - 1:
            return op_id
        time.sleep(5 * 2 ** n)
    raise AssertionError("no create was attempted")


def _unprotect_and_remove(ctx, cf, stack_set):
    """Lift termination protection on each instance's stack, then remove the instance; gone is done."""
    try:
        listed = cf.list_stack_instances(StackSetName=stack_set)["Summaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StackSetNotFoundException":
            return
        raise
    if not listed:
        return
    for row in listed:
        if not row.get("StackId"):
            continue
        status = cf.describe_stacks(StackName=row["StackId"])["Stacks"][0]["StackStatus"]
        if status != "DELETE_COMPLETE":
            cf.update_termination_protection(EnableTerminationProtection=False,
                                             StackName=row["StackId"])
    op_id = cf.delete_stack_instances(StackSetName=stack_set, Accounts=[ctx.account],
                                      Regions=[ctx.region], RetainStacks=False)["OperationId"]
    op = _finished(ctx, cf, stack_set, op_id)
    if op["Status"] != "SUCCEEDED":
        raise AssertionError(f"removing the stack instance ended {op['Status']!r}")


def _policy_present(ctx, iam, arn):
    """GetPolicy's ARN for ``arn`` once IAM serves it."""
    stop = _cap(ctx, 90.0)
    while True:
        try:
            return iam.get_policy(PolicyArn=arn)["Policy"]["Arn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity" or time.monotonic() > stop:
                raise
        time.sleep(2)


def _policy_refusal(ctx, iam, arn):
    """(code, message) once GetPolicy refuses ``arn``, polled while the delete settles."""
    stop = _cap(ctx, 90.0)
    while True:
        try:
            iam.get_policy(PolicyArn=arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > stop:
            raise AssertionError("the policy still answers after its stack was deleted")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteStackInstances fails for an instance whose stack has termination protection on, and
    the stack and its IAM policy survive; with protection lifted the same delete succeeds.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-protect-stacks.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DeleteStackInstances.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    acct_arn = f"arn:{partition}:iam::{ctx.account}"
    admin_name = ctx.unique_name("sim2real-xsvc-tpadmin-")
    exec_name = ctx.unique_name("sim2real-xsvc-tpexec-")
    stack_set = ctx.unique_name("sim2real-xsvc-tpset-")
    policy_name = ctx.unique_name("sim2real-xsvc-tppolicy-")
    policy_arn = f"{acct_arn}:policy/{policy_name}"

    admin_arn = _role(ctx, iam, admin_name,
                      {"Principal": {"Service": "cloudformation.amazonaws.com"}},
                      [{"Action": "sts:AssumeRole", "Resource": f"{acct_arn}:role/{exec_name}"}])
    assert re.fullmatch(rf"{re.escape(acct_arn)}:role/{re.escape(admin_name)}", admin_arn), (
        f"CreateRole answered an ARN of length {len(admin_arn)} not in the role ARN form"
    )
    _role(ctx, iam, exec_name,
          {"Principal": {"AWS": f"{acct_arn}:root"},
           "Condition": {"ArnEquals": {"aws:PrincipalArn": admin_arn}}},
          [{"Action": "cloudformation:*", "Resource": "*"},
           {"Action": ["iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy",
                       "iam:GetPolicyVersion", "iam:ListPolicyVersions",
                       "iam:ListEntitiesForPolicy", "iam:DeletePolicyVersion",
                       "iam:TagPolicy", "iam:ListPolicyTags"],
            "Resource": policy_arn}])

    body = json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"Guarded": {
        "Type": "AWS::IAM::ManagedPolicy",
        "Properties": {"ManagedPolicyName": policy_name, "PolicyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sns:GetTopicAttributes",
                           "Resource": f"arn:{partition}:sns:{ctx.region}:{ctx.account}:none"}],
        }},
    }}})
    cf.create_stack_set(StackSetName=stack_set, TemplateBody=body,
                        Capabilities=["CAPABILITY_NAMED_IAM"], PermissionModel="SELF_MANAGED",
                        AdministrationRoleARN=admin_arn, ExecutionRoleName=exec_name,
                        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cf.delete_stack_set(StackSetName=stack_set),
                             "StackSetNotFoundException"))
    ctx.on_cleanup(lambda: _unprotect_and_remove(ctx, cf, stack_set))
    first_op = _deploy_instance(ctx, cf, stack_set)
    instance = cf.describe_stack_instance(StackSetName=stack_set, StackInstanceAccount=ctx.account,
                                          StackInstanceRegion=ctx.region)["StackInstance"]
    stack_id = instance["StackId"]
    assert re.fullmatch(rf"arn:{re.escape(partition)}:cloudformation:{re.escape(ctx.region)}:"
                        rf"{ctx.account}:stack/StackSet-{re.escape(stack_set)}-{_UUID}/{_UUID}",
                        stack_id), (
        f"DescribeStackInstance answered a StackId of length {len(stack_id)} not in the "
        "stack ARN form"
    )
    assert _result_statuses(cf, stack_set, first_op) == [(ctx.account, ctx.region, "SUCCEEDED")], (
        "the instance's create operation did not succeed in this account and Region"
    )
    assert _policy_present(ctx, iam, policy_arn) == policy_arn, "IAM serves another policy ARN"

    cf.update_termination_protection(EnableTerminationProtection=True, StackName=stack_id)
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    assert stack["EnableTerminationProtection"] is True, (
        f"the instance's stack reports protection {stack['EnableTerminationProtection']!r}"
    )

    refused_op = cf.delete_stack_instances(StackSetName=stack_set, Accounts=[ctx.account],
                                           Regions=[ctx.region], RetainStacks=False,
                                           OperationPreferences=_ONE_AT_A_TIME)["OperationId"]
    refused = _finished(ctx, cf, stack_set, refused_op)
    assert (refused["Action"], refused["Status"]) == ("DELETE", "FAILED"), (
        f"deleting a protected instance ended {refused['Action']!r} {refused['Status']!r}"
    )
    rows = _result_statuses(cf, stack_set, refused_op)
    assert rows == [(ctx.account, ctx.region, "FAILED")], (
        f"the protected delete's results read {[r[2] for r in rows]!r}"
    )
    # The same stack refuses a direct delete for its protection, by code and exact message.
    try:
        cf.delete_stack(StackName=stack_id)
    except ClientError as exc:
        direct = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("DeleteStack accepted the termination-protected stack")
    assert direct == ("ValidationError", f"Stack [{stack_id}] cannot be deleted while "
                                         "TerminationProtection is enabled"), (
        f"deleting the protected stack directly gave {direct[0]!r} with a message of length "
        f"{len(direct[1])}"
    )
    # Nothing was removed: the stack, its policy and the stack set's instance remain.
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    assert (stack["StackStatus"], stack["EnableTerminationProtection"]) == (
        "CREATE_COMPLETE", True), f"the protected stack reads {stack['StackStatus']!r}"
    assert _policy_present(ctx, iam, policy_arn) == policy_arn, (
        "the protected stack's policy no longer answers under its ARN"
    )
    listed = [s["StackId"] for s in cf.list_stack_instances(StackSetName=stack_set)["Summaries"]]
    assert listed == [stack_id], f"the stack set lists {len(listed)} instance(s) after the refusal"

    cf.update_termination_protection(EnableTerminationProtection=False, StackName=stack_id)
    allowed_op = cf.delete_stack_instances(StackSetName=stack_set, Accounts=[ctx.account],
                                           Regions=[ctx.region], RetainStacks=False,
                                           OperationPreferences=_ONE_AT_A_TIME)["OperationId"]
    allowed = _finished(ctx, cf, stack_set, allowed_op)
    assert allowed["Status"] == "SUCCEEDED", (
        f"the delete with protection lifted ended {allowed['Status']!r}"
    )
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    assert stack["StackStatus"] == "DELETE_COMPLETE", (
        f"the unprotected instance's stack reads {stack['StackStatus']!r}"
    )
    gone = _policy_refusal(ctx, iam, policy_arn)
    assert gone == ("NoSuchEntity", f"Policy {policy_arn} was not found."), (
        f"reading the removed policy gave {gone[0]!r} with a message of length {len(gone[1])}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
