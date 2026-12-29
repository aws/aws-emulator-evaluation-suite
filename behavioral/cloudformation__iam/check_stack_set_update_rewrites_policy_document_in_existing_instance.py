"""stack-set-update-rewrites-policy-document-in-existing-instance."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stack-set-update-rewrites-policy-document-in-existing-instance"
GROUP = "deploy"
SERVICES = ["cloudformation", "iam"]

_DONE = frozenset({"SUCCEEDED", "FAILED", "STOPPED"})


def _gone_ok(undo, *codes):
    """Run ``undo``; only the named not-found codes count as already deleted."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return call


def _make_role(ctx, iam, name, trust_statement, permissions):
    doc = {"Version": "2012-10-17", "Statement": [trust_statement]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": permissions}))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                            "NoSuchEntity"))
    return arn


def _document(partition, region, account, topic):
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sns:GetTopicAttributes",
        "Resource": f"arn:{partition}:sns:{region}:{account}:{topic}",
    }]}


def _body(policy_name, document):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Grant": {"Type": "AWS::IAM::ManagedPolicy", "Properties": {
            "ManagedPolicyName": policy_name, "PolicyDocument": document,
        }}},
    }, sort_keys=True)


def _await_op(cf, name, op_id, budget_s=600.0):
    deadline = time.monotonic() + budget_s
    while True:
        op = cf.describe_stack_set_operation(StackSetName=name, OperationId=op_id)["StackSetOperation"]
        if op["Status"] in _DONE:
            return op
        if time.monotonic() > deadline:
            raise AssertionError(f"stack set operation still {op['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _add_instance(cf, name, account, region):
    """CreateStackInstances, repeated a few times while the new roles become assumable."""
    for attempt in range(3):
        op_id = cf.create_stack_instances(StackSetName=name, Accounts=[account], Regions=[region])[
            "OperationId"]
        if _await_op(cf, name, op_id)["Status"] == "SUCCEEDED" or attempt == 2:
            return op_id
        time.sleep(10 * 2 ** attempt)
    raise AssertionError("unreachable")


def _drop_instance(cf, name, account, region):
    """DeleteStackInstances (stacks not retained) and wait; a gone stack set is done."""
    try:
        listed = [s for page in cf.get_paginator("list_stack_instances").paginate(StackSetName=name)
                  for s in page["Summaries"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StackSetNotFoundException":
            return
        raise
    if not listed:
        return
    # An operation still running (a cut-short update) is waited out before the delete.
    for page in cf.get_paginator("list_stack_set_operations").paginate(StackSetName=name):
        for op in page["Summaries"]:
            if op["Status"] not in _DONE:
                _await_op(cf, name, op["OperationId"])
    op_id = cf.delete_stack_instances(StackSetName=name, Accounts=[account], Regions=[region],
                                      RetainStacks=False)["OperationId"]
    status = _await_op(cf, name, op_id)["Status"]
    if status != "SUCCEEDED":
        raise AssertionError(f"stack instance delete ended {status!r}")


def _served_document(iam, arn, want):
    """(PolicyId, default document), polled up to 50 s until IAM serves ``want``."""
    for _ in range(25):
        policy = iam.get_policy(PolicyArn=arn)["Policy"]
        version = iam.get_policy_version(PolicyArn=arn, VersionId=policy["DefaultVersionId"])
        served = version["PolicyVersion"]["Document"]
        if served == want:
            break
        time.sleep(2)
    assert re.fullmatch(r"ANPA[A-Z0-9]{17,}", policy["PolicyId"]), (
        f"GetPolicy returned PolicyId {policy['PolicyId']!r}"
    )
    return policy["PolicyId"], served


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateStackSet with a new template reprovisions the stack instance already deployed: its
    stack runs the new template and IAM serves the new document on the same managed policy.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-update.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    set_name = ctx.unique_name("sim2real-xsvc-ssupd-")
    admin = ctx.unique_name("sim2real-xsvc-ssupd-adm-")
    execution = ctx.unique_name("sim2real-xsvc-ssupd-exe-")
    policy_name = ctx.unique_name("sim2real-xsvc-ssupd-pol-")
    policy_arn = f"arn:{partition}:iam::{ctx.account}:policy/{policy_name}"
    execution_arn = f"arn:{partition}:iam::{ctx.account}:role/{execution}"

    admin_arn = _make_role(
        ctx, iam, admin,
        {"Effect": "Allow", "Action": "sts:AssumeRole",
         "Principal": {"Service": "cloudformation.amazonaws.com"}},
        [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": execution_arn}],
    )
    _make_role(
        ctx, iam, execution,
        {"Effect": "Allow", "Action": "sts:AssumeRole",
         "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
         "Condition": {"ArnEquals": {"aws:PrincipalArn": admin_arn}}},
        [{"Effect": "Allow", "Action": "cloudformation:*", "Resource": "*"},
         {"Effect": "Allow", "Resource": policy_arn,
          "Action": ["iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy", "iam:GetPolicyVersion",
                     "iam:ListPolicyVersions", "iam:CreatePolicyVersion",
                     "iam:DeletePolicyVersion", "iam:TagPolicy", "iam:UntagPolicy"]}],
    )
    # fixed-wait: IAM role propagation has no readable condition; the instance create also retries.
    time.sleep(10)

    first_doc = _document(partition, ctx.region, ctx.account, f"{policy_name}-before")
    cf.create_stack_set(
        StackSetName=set_name, TemplateBody=_body(policy_name, first_doc),
        Capabilities=["CAPABILITY_NAMED_IAM"], PermissionModel="SELF_MANAGED",
        AdministrationRoleARN=admin_arn, ExecutionRoleName=execution,
        Tags=[{"Key": "sim2real", "Value": set_name}],
    )
    ctx.on_cleanup(_gone_ok(lambda: cf.delete_stack_set(StackSetName=set_name),
                            "StackSetNotFoundException"))
    ctx.on_cleanup(lambda: _drop_instance(cf, set_name, ctx.account, ctx.region))

    op_id = _add_instance(cf, set_name, ctx.account, ctx.region)
    status = _await_op(cf, set_name, op_id)["Status"]
    assert status == "SUCCEEDED", f"the instance create ended {status!r}"
    policy_id, served = _served_document(iam, policy_arn, first_doc)
    assert served == first_doc, f"IAM serves {served!r} before the update, expected {first_doc!r}"
    stack_id = cf.describe_stack_instance(
        StackSetName=set_name, StackInstanceAccount=ctx.account, StackInstanceRegion=ctx.region,
    )["StackInstance"]["StackId"]
    stack_shape = (rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
                   rf"stack/StackSet-{re.escape(set_name)}-[0-9a-f-]{{36}}/[0-9a-f-]{{36}}")
    assert re.fullmatch(stack_shape, stack_id), f"the stack instance reads StackId {stack_id!r}"

    second_doc = _document(partition, ctx.region, ctx.account, f"{policy_name}-after")
    second_body = _body(policy_name, second_doc)
    update_id = cf.update_stack_set(
        StackSetName=set_name, TemplateBody=second_body, Capabilities=["CAPABILITY_NAMED_IAM"],
        AdministrationRoleARN=admin_arn, ExecutionRoleName=execution,
    )["OperationId"]
    op = _await_op(cf, set_name, update_id)
    assert (op["Action"], op["Status"]) == ("UPDATE", "SUCCEEDED"), (
        f"the update operation reads {(op['Action'], op['Status'])!r}"
    )
    results = sorted((r["Account"] == ctx.account, r["Region"], r["Status"])
                     for page in cf.get_paginator("list_stack_set_operation_results").paginate(
                         StackSetName=set_name, OperationId=update_id)
                     for r in page["Summaries"])
    assert results == [(True, ctx.region, "SUCCEEDED")], f"update results {results!r}"

    # The existing instance: same stack, now holding the new template, and CURRENT.
    instance = cf.describe_stack_instance(
        StackSetName=set_name, StackInstanceAccount=ctx.account, StackInstanceRegion=ctx.region,
    )["StackInstance"]
    assert (instance["StackId"] == stack_id, instance["Status"]) == (True, "CURRENT"), (
        f"after the update the instance is same-stack={instance['StackId'] == stack_id} "
        f"status={instance['Status']!r}"
    )
    # boto3 hands a JSON template back already parsed; a string body is parsed here.
    deployed = cf.get_template(StackName=stack_id)["TemplateBody"]
    deployed = json.loads(deployed) if isinstance(deployed, str) else json.loads(json.dumps(deployed))
    assert deployed == json.loads(second_body), f"the instance stack runs {deployed!r}"

    # IAM: the same policy (PolicyId unchanged) now serves the second document.
    after_id, served = _served_document(iam, policy_arn, second_doc)
    assert after_id == policy_id, "the update replaced the managed policy instead of updating it"
    assert served == second_doc, f"IAM serves {served!r} after the update, expected {second_doc!r}"

    _drop_instance(cf, set_name, ctx.account, ctx.region)
    err = None
    for _ in range(25):
        try:
            iam.get_policy(PolicyArn=policy_arn)
        except ClientError as exc:
            err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        time.sleep(2)
    assert err == ("NoSuchEntity", f"Policy {policy_arn} was not found."), (
        f"reading the policy after the instance delete gave {err!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
