"""deploy-stackset-own-roles-operations-report-no-failed-instances."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stackset-own-roles-operations-report-no-failed-instances"
GROUP = "deploy"
SERVICES = ["cloudformation", "iam"]

_OP_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED")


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


def _role(ctx, iam, name, trusted, statement):
    """A role whose trust statement is ``trusted``, with one inline statement."""
    trust = {"Version": "2012-10-17",
             "Statement": [dict(trusted, Effect="Allow", Action="sts:AssumeRole")]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="stackset-access", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [statement]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="stackset-access"),
        "NoSuchEntity",
    ))
    return arn


def _policy_doc(partition, ctx, marker):
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sqs:GetQueueAttributes",
        "Resource": f"arn:{partition}:sqs:{ctx.region}:{ctx.account}:{marker}",
    }]}


def _template(policy_name, doc):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Policy": {"Type": "AWS::IAM::ManagedPolicy", "Properties": {
            "ManagedPolicyName": policy_name, "PolicyDocument": doc,
        }}},
    })


def _wait_operation(cf, stack_set, op_id, timeout_s=600.0):
    deadline = time.monotonic() + timeout_s
    while True:
        op = cf.describe_stack_set_operation(StackSetName=stack_set, OperationId=op_id)
        if op["StackSetOperation"]["Status"] in _OP_TERMINAL:
            return op["StackSetOperation"]
        if time.monotonic() > deadline:
            raise AssertionError(f"operation still {op['StackSetOperation']['Status']!r}")
        time.sleep(2)


def _listed_operation(cf, stack_set, op_id):
    rows = [s for page in cf.get_paginator("list_stack_set_operations").paginate(
        StackSetName=stack_set) for s in page["Summaries"] if s["OperationId"] == op_id]
    assert len(rows) == 1, f"ListStackSetOperations lists operation {op_id!r} {len(rows)} times"
    return rows[0]


def _results(cf, stack_set, op_id):
    return sorted(
        (r["Account"], r["Region"], r["Status"])
        for page in cf.get_paginator("list_stack_set_operation_results").paginate(
            StackSetName=stack_set, OperationId=op_id)
        for r in page["Summaries"]
    )


def _delete_instances(cf, stack_set, account, region):
    """Remove the stack set's instance and its stack, waiting for the operation; gone is done."""
    try:
        listed = cf.list_stack_instances(StackSetName=stack_set)["Summaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StackSetNotFoundException":
            return
        raise
    if not listed:
        return
    op_id = cf.delete_stack_instances(StackSetName=stack_set, Accounts=[account],
                                      Regions=[region], RetainStacks=False)["OperationId"]
    op = _wait_operation(cf, stack_set, op_id)
    if op["Status"] != "SUCCEEDED":
        raise AssertionError(f"stack instance delete ended {op['Status']!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A self-managed stack set run through roles the account owns deploys its IAM policy, and its
    create and delete operations report zero failed instances in Describe and List alike.
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    admin_name = ctx.unique_name("sim2real-ssadm-")
    exec_name = ctx.unique_name("sim2real-ssexec-")
    stack_set = ctx.unique_name("sim2real-ssops-")
    policy_name = ctx.unique_name("sim2real-sspol-")
    policy_arn = f"arn:{partition}:iam::{ctx.account}:policy/{policy_name}"
    exec_arn = f"arn:{partition}:iam::{ctx.account}:role/{exec_name}"

    admin_arn = _role(ctx, iam, admin_name, {"Principal": {"Service": "cloudformation.amazonaws.com"}},
                      {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": exec_arn})
    # The execution role trusts the account, narrowed to the administration role by its ARN.
    _role(ctx, iam, exec_name, {
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Condition": {"ArnEquals": {"aws:PrincipalArn": admin_arn}},
    }, {
        "Effect": "Allow",
        "Action": ["cloudformation:*", "iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy",
                   "iam:GetPolicyVersion", "iam:ListPolicyVersions", "iam:CreatePolicyVersion",
                   "iam:DeletePolicyVersion", "iam:TagPolicy", "iam:UntagPolicy"],
        "Resource": "*",
    })

    doc = _policy_doc(partition, ctx, policy_name)
    cf.create_stack_set(
        StackSetName=stack_set, TemplateBody=_template(policy_name, doc),
        Capabilities=["CAPABILITY_NAMED_IAM"], PermissionModel="SELF_MANAGED",
        AdministrationRoleARN=admin_arn, ExecutionRoleName=exec_name,
        Tags=[{"Key": "sim2real", "Value": stack_set}],
    )
    ctx.on_cleanup(_teardown(lambda: cf.delete_stack_set(StackSetName=stack_set),
                             "StackSetNotFoundException"))
    ctx.on_cleanup(lambda: _delete_instances(cf, stack_set, ctx.account, ctx.region))
    op_id = _create_instance(cf, stack_set, ctx.account, ctx.region)

    created = _graded_operation(cf, stack_set, op_id, "CREATE")
    assert created == ("SUCCEEDED", 0, 1, 1), (
        f"create operation (status, failed, instances, accounts) reads {created!r}"
    )
    results = _results(cf, stack_set, op_id)
    assert results == [(ctx.account, ctx.region, "SUCCEEDED")], (
        f"ListStackSetOperationResults has {len(results)} row(s): {[r[2] for r in results]!r}"
    )

    # The instance's stack ran in the execution role and created the policy IAM now serves.
    instance = cf.describe_stack_instance(StackSetName=stack_set, StackInstanceAccount=ctx.account,
                                          StackInstanceRegion=ctx.region)["StackInstance"]
    assert instance["Status"] == "CURRENT", f"stack instance status {instance['Status']!r}"
    resource = cf.describe_stack_resource(StackName=instance["StackId"],
                                          LogicalResourceId="Policy")["StackResourceDetail"]
    assert resource["PhysicalResourceId"] == policy_arn, (
        f"the instance's policy resource has physical id of length {len(resource['PhysicalResourceId'])}"
    )
    policy = iam.get_policy(PolicyArn=policy_arn)["Policy"]
    served = iam.get_policy_version(PolicyArn=policy_arn, VersionId=policy["DefaultVersionId"])
    assert served["PolicyVersion"]["Document"] == doc, (
        f"IAM serves the policy document {served['PolicyVersion']['Document']!r}, expected {doc!r}"
    )

    del_id = cf.delete_stack_instances(StackSetName=stack_set, Accounts=[ctx.account],
                                       Regions=[ctx.region], RetainStacks=False)["OperationId"]
    deleted = _graded_operation(cf, stack_set, del_id, "DELETE")
    assert deleted == ("SUCCEEDED", 0, 1, 1), (
        f"delete operation (status, failed, instances, accounts) reads {deleted!r}"
    )
    until_raises(lambda: iam.get_policy(PolicyArn=policy_arn))
    try:
        iam.get_policy(PolicyArn=policy_arn)
        raise AssertionError("the stack instance's policy still answers after the delete")
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    assert code == "NoSuchEntity", f"reading the removed policy gave {code!r}: {message!r}"
    assert message.startswith("Policy ") and message.endswith(" was not found."), (
        f"reading the removed policy gave the message {message!r}"
    )
    named = message[len("Policy "):-len(" was not found.")]
    assert named == policy_arn, f"the not-found answer names an ARN of length {len(named)}"


def _create_instance(cf, stack_set, account, region, attempts=4):
    """CreateStackInstances, repeated while the new roles propagate; return the last operation id.

    Repeating the operation under a new operation id retries the instance left OUTDATED.
    """
    for attempt in range(attempts):
        op_id = cf.create_stack_instances(
            StackSetName=stack_set, Accounts=[account], Regions=[region],
            OperationPreferences={"FailureToleranceCount": 0, "MaxConcurrentCount": 1},
        )["OperationId"]
        if _wait_operation(cf, stack_set, op_id)["Status"] == "SUCCEEDED" or attempt == attempts - 1:
            return op_id
        time.sleep(5 * 2 ** attempt)
    raise AssertionError("unreachable")


def _graded_operation(cf, stack_set, op_id, action):
    """(Status, Failed, Total instances, Total accounts) once terminal; List agrees with Describe."""
    op = _wait_operation(cf, stack_set, op_id)
    assert op["Action"] == action, f"operation action {op['Action']!r}, expected {action!r}"
    d = op.get("StatusDetails", {})
    described = (op["Status"], d.get("FailedStackInstancesCount"),
                 d.get("TotalStackInstancesCount"), d.get("TotalAccountsCount"))
    # ListStackSetOperations is a second view of the same operation, so it is polled to agree.
    deadline = time.monotonic() + 60
    while True:
        row = _listed_operation(cf, stack_set, op_id)
        ld = row.get("StatusDetails", {})
        listed = (row["Status"], ld.get("FailedStackInstancesCount"),
                  ld.get("TotalStackInstancesCount"), ld.get("TotalAccountsCount"))
        if listed == described or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == described, f"ListStackSetOperations reads {listed!r}, Describe {described!r}"
    return described


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete)."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
