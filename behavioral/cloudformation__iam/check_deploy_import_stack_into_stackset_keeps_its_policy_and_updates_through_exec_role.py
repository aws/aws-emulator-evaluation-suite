"""deploy-import-stack-into-stackset-keeps-its-policy-and-updates-through-exec-role."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-import-stack-into-stackset-keeps-its-policy-and-updates-through-exec-role"
GROUP = "deploy"
SERVICES = ["cloudformation", "iam"]

_OP_END = ("SUCCEEDED", "FAILED", "STOPPED")
_STACK_END = ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
              "DELETE_COMPLETE", "DELETE_FAILED")
_SERIAL = {"FailureToleranceCount": 0, "MaxConcurrentCount": 1}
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


def _stop_at(ctx, seconds):
    left = ctx.time_left()
    return time.monotonic() + (seconds if left is None else max(5.0, min(seconds, left - 60.0)))


def _with_role(ctx, iam, name, trust, allow):
    """Create role ``name`` trusting ``trust``, granted ``allow`` inline; register the deletes."""
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            dict(trust, Effect="Allow", Action="sts:AssumeRole")]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="import-grant", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": allow}))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="import-grant"),
        "NoSuchEntity"))
    return arn


def _stack_status(ctx, cf, stack_id):
    """The stack's status once it is terminal."""
    stop = _stop_at(ctx, 300.0)
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _STACK_END:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r}")
        time.sleep(2)


def _delete_stack(ctx, cf, stack_id):
    """Delete the stack by id and wait for DELETE_COMPLETE."""
    cf.delete_stack(StackName=stack_id)
    status = _stack_status(ctx, cf, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _op(ctx, cf, stack_set, op_id):
    """The stack set operation once terminal."""
    stop = _stop_at(ctx, 600.0)
    while True:
        op = cf.describe_stack_set_operation(StackSetName=stack_set,
                                             OperationId=op_id)["StackSetOperation"]
        if op["Status"] in _OP_END:
            return op
        if time.monotonic() > stop:
            raise AssertionError(f"the {op['Action']} operation is still {op['Status']!r}")
        time.sleep(2)


def _drop_instances(ctx, cf, stack_set):
    """Remove every instance of the stack set with its stack; a missing stack set is done."""
    try:
        rows = cf.list_stack_instances(StackSetName=stack_set)["Summaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StackSetNotFoundException":
            return
        raise
    if not rows:
        return
    op_id = cf.delete_stack_instances(StackSetName=stack_set, Accounts=[ctx.account],
                                      Regions=[ctx.region], RetainStacks=False)["OperationId"]
    status = _op(ctx, cf, stack_set, op_id)["Status"]
    if status != "SUCCEEDED":
        raise AssertionError(f"removing the stack instances ended {status!r}")


def _import(ctx, cf, stack_set, stack_id, tries=4):
    """ImportStacksToStackSet, run again under a new operation while the new roles propagate."""
    for n in range(tries):
        op_id = cf.import_stacks_to_stack_set(StackSetName=stack_set, StackIds=[stack_id],
                                              OperationPreferences=_SERIAL)["OperationId"]
        op = _op(ctx, cf, stack_set, op_id)
        if op["Status"] == "SUCCEEDED" or n == tries - 1:
            return op
        time.sleep(5 * 2 ** n)
    raise AssertionError("no import was attempted")


def _served(ctx, iam, arn, want_doc):
    """(PolicyId, default document) once IAM serves ``want_doc`` as the policy's default version."""
    stop = _stop_at(ctx, 90.0)
    while True:
        policy = iam.get_policy(PolicyArn=arn)["Policy"]
        doc = iam.get_policy_version(PolicyArn=arn,
                                     VersionId=policy["DefaultVersionId"])["PolicyVersion"]
        if doc["Document"] == want_doc or time.monotonic() > stop:
            return policy["PolicyId"], doc["Document"]
        time.sleep(2)


def _doc(partition, ctx, topic):
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sns:GetTopicAttributes",
        "Resource": f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{topic}",
    }]}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack imported into a self-managed stack set becomes its instance without recreating the
    stack's IAM policy, and the next stack set update changes that same policy in place.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/self-managed-import.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_ImportStacksToStackSet.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    in_account = f"arn:{partition}:iam::{ctx.account}"
    admin_name = ctx.unique_name("sim2real-xsvc-imadmin-")
    exec_name = ctx.unique_name("sim2real-xsvc-imexec-")
    stack_name = ctx.unique_name("sim2real-xsvc-imstack-")
    stack_set = ctx.unique_name("sim2real-xsvc-imset-")
    policy_name = ctx.unique_name("sim2real-xsvc-impolicy-")
    policy_arn = f"{in_account}:policy/{policy_name}"

    admin_arn = _with_role(ctx, iam, admin_name,
                           {"Principal": {"Service": "cloudformation.amazonaws.com"}},
                           [{"Effect": "Allow", "Action": "sts:AssumeRole",
                             "Resource": f"{in_account}:role/{exec_name}"}])
    assert re.fullmatch(rf"{re.escape(in_account)}:role/{re.escape(admin_name)}", admin_arn), (
        f"CreateRole answered an ARN of length {len(admin_arn)} not in the role ARN form"
    )
    # GetTemplate is within cloudformation:*, which an import's execution role must hold.
    _with_role(ctx, iam, exec_name,
               {"Principal": {"AWS": f"{in_account}:root"},
                "Condition": {"ArnEquals": {"aws:PrincipalArn": admin_arn}}},
               [{"Effect": "Allow", "Action": "cloudformation:*", "Resource": "*"},
                {"Effect": "Allow", "Resource": policy_arn,
                 "Action": ["iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy",
                            "iam:GetPolicyVersion", "iam:ListPolicyVersions",
                            "iam:CreatePolicyVersion", "iam:DeletePolicyVersion",
                            "iam:ListEntitiesForPolicy", "iam:ListPolicyTags",
                            "iam:TagPolicy", "iam:UntagPolicy"]}])

    template = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Topic": {"Type": "String", "Default": "first"}},
        "Resources": {"Grant": {"Type": "AWS::IAM::ManagedPolicy", "Properties": {
            "ManagedPolicyName": policy_name,
            "PolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": "sns:GetTopicAttributes",
                "Resource": {"Fn::Sub": "arn:${AWS::Partition}:sns:${AWS::Region}:"
                                        "${AWS::AccountId}:${Topic}"},
            }]},
        }}},
    })
    stack_id = cf.create_stack(StackName=stack_name, TemplateBody=template,
                               Capabilities=["CAPABILITY_NAMED_IAM"],
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(ctx, cf, stack_id))
    assert re.fullmatch(rf"arn:{re.escape(partition)}:cloudformation:{re.escape(ctx.region)}:"
                        rf"{ctx.account}:stack/{re.escape(stack_name)}/{_UUID}", stack_id), (
        f"CreateStack answered a StackId of length {len(stack_id)} not in the stack ARN form"
    )
    status = _stack_status(ctx, cf, stack_id)
    assert status == "CREATE_COMPLETE", f"the stack to import ended {status!r}"
    original_id, original_doc = _served(ctx, iam, policy_arn, _doc(partition, ctx, "first"))
    assert re.fullmatch(r"ANPA[A-Z0-9]+", original_id), (
        f"GetPolicy answered a PolicyId of length {len(original_id)} without the ANPA form"
    )
    assert original_doc == _doc(partition, ctx, "first"), (
        f"the stack's policy serves {original_doc!r}"
    )

    cf.create_stack_set(StackSetName=stack_set, TemplateBody=template,
                        Capabilities=["CAPABILITY_NAMED_IAM"], PermissionModel="SELF_MANAGED",
                        AdministrationRoleARN=admin_arn, ExecutionRoleName=exec_name,
                        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cf.delete_stack_set(StackSetName=stack_set),
                             "StackSetNotFoundException"))
    ctx.on_cleanup(lambda: _drop_instances(ctx, cf, stack_set))

    imported = _import(ctx, cf, stack_set, stack_id)
    assert imported["Status"] == "SUCCEEDED", f"the import ended {imported['Status']!r}"
    assert imported["ExecutionRoleName"] == exec_name, (
        f"the import ran under a role name of length {len(imported['ExecutionRoleName'])}"
    )
    assert imported["AdministrationRoleARN"] == admin_arn, "the import names another admin role"
    instances = [(s["StackId"], s["Account"], s["Region"])
                 for page in cf.get_paginator("list_stack_instances").paginate(
                     StackSetName=stack_set)
                 for s in page["Summaries"]]
    assert instances == [(stack_id, ctx.account, ctx.region)], (
        f"the stack set lists {len(instances)} instance(s), not the imported stack alone"
    )
    instance = cf.describe_stack_instance(StackSetName=stack_set, StackInstanceAccount=ctx.account,
                                          StackInstanceRegion=ctx.region)["StackInstance"]
    assert instance["Status"] == "CURRENT", f"the imported instance reads {instance['Status']!r}"
    # The import adopts the stack: its policy is the same IAM entity, not a recreated one.
    kept_id, kept_doc = _served(ctx, iam, policy_arn, _doc(partition, ctx, "first"))
    assert (kept_id, kept_doc) == (original_id, original_doc), (
        "the policy changed identity or document across the import"
    )

    op_id = cf.update_stack_set(
        StackSetName=stack_set, UsePreviousTemplate=True, Capabilities=["CAPABILITY_NAMED_IAM"],
        Parameters=[{"ParameterKey": "Topic", "ParameterValue": "second"}],
        AdministrationRoleARN=admin_arn, ExecutionRoleName=exec_name,
        OperationPreferences=_SERIAL,
    )["OperationId"]
    updated = _op(ctx, cf, stack_set, op_id)
    assert (updated["Action"], updated["Status"]) == ("UPDATE", "SUCCEEDED"), (
        f"the update of the imported instance ended {updated['Action']!r} {updated['Status']!r}"
    )
    overrides = cf.describe_stack_instance(
        StackSetName=stack_set, StackInstanceAccount=ctx.account,
        StackInstanceRegion=ctx.region)["StackInstance"].get("ParameterOverrides")
    # An imported stack keeps its own parameter values: the stack set's new value does not reach it.
    after_set_id, after_set_doc = _served(ctx, iam, policy_arn, _doc(partition, ctx, "first"))
    assert (after_set_id, after_set_doc) == (original_id, original_doc), (
        f"after the stack set parameter update the imported policy serves {after_set_doc!r}; "
        f"instance overrides {overrides!r}"
    )

    op_id = cf.update_stack_instances(
        StackSetName=stack_set, Accounts=[ctx.account], Regions=[ctx.region],
        ParameterOverrides=[{"ParameterKey": "Topic", "ParameterValue": "second"}],
        OperationPreferences=_SERIAL,
    )["OperationId"]
    overridden = _op(ctx, cf, stack_set, op_id)
    assert (overridden["Status"], overridden["ExecutionRoleName"]) == ("SUCCEEDED", exec_name), (
        f"the instance override ended {overridden['Status']!r}"
    )
    new_id, new_doc = _served(ctx, iam, policy_arn, _doc(partition, ctx, "second"))
    assert new_doc == _doc(partition, ctx, "second"), (
        f"after the instance override the policy serves {new_doc!r}"
    )
    assert new_id == original_id, "the instance override replaced the imported policy"
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert status == "UPDATE_COMPLETE", f"the imported stack reads {status!r} after the override"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
