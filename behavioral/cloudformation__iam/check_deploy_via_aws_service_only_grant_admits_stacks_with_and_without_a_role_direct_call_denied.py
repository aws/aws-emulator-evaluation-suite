"""deploy-via-aws-service-only-grant-admits-stacks-with-and-without-a-role-direct-call-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-via-aws-service-only-grant-admits-stacks-with-and-without-a-role-direct-call-denied"
GROUP = "deploy"
SERVICES = ["cloudformation", "iam"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# ---- Check-specific: the template, then run(). ----

_SESSION = "sim2real-fas"
_ATTEMPTS = 10  # bounded retries while a new role and its policy reach STS and IAM
# An IAM denial may end with a pointer to its authorization details, which carries a per-request
# id; the decision itself is the text before that pointer.
_POINTER = re.compile(
    r"\. Go to https://\S+/authorization-details/(?P<id>[0-9a-z]+) for complete details, or call "
    r"the GetRequestAuthorizationDetails API with the following authorization id: (?P=id)$")


def _caller_policy(partition, account, role_name, prefix):
    """Stack calls for anyone; IAM policy writes under ``prefix`` only through an AWS service."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "StackCalls", "Effect": "Allow",
             "Action": ["cloudformation:CreateStack", "cloudformation:DeleteStack",
                        "cloudformation:DescribeStacks", "cloudformation:DescribeStackEvents",
                        "cloudformation:TagResource", "cloudformation:ValidateTemplate"],
             "Resource": "*"},
            {"Sid": "HandOwnRoleToStacks", "Effect": "Allow", "Action": "iam:PassRole",
             "Resource": f"arn:{partition}:iam::{account}:role/{role_name}",
             "Condition": {"StringEquals": {"iam:PassedToService": "cloudformation.amazonaws.com"}}},
            {"Sid": "PolicyWritesViaService", "Effect": "Allow",
             "Action": ["iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy",
                        "iam:GetPolicyVersion", "iam:ListPolicyVersions",
                        "iam:ListEntitiesForPolicy", "iam:CreatePolicyVersion",
                        "iam:DeletePolicyVersion", "iam:TagPolicy", "iam:UntagPolicy",
                        "iam:ListPolicyTags"],
             "Resource": f"arn:{partition}:iam::{account}:policy/{prefix}*",
             "Condition": {"Bool": {"aws:ViaAWSService": "true"}}},
        ],
    }


def _grant(partition, account, queue_name):
    return {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "ReadOneQueue", "Effect": "Allow", "Action": "sqs:GetQueueUrl",
                       "Resource": f"arn:{partition}:sqs:*:{account}:{queue_name}"}],
    }


def _template(policy_name):
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "ReadOneQueue", "Effect": "Allow", "Action": "sqs:GetQueueUrl",
                       "Resource": {"Fn::Sub": "arn:${AWS::Partition}:sqs:*:${AWS::AccountId}:"
                                               + policy_name}}],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Grant": {"Type": "AWS::IAM::ManagedPolicy", "Properties": {
            "ManagedPolicyName": policy_name,
            "PolicyDocument": grant,
        }}},
        "Outputs": {"PolicyArn": {"Value": {"Ref": "Grant"}}},
    })


def _retry_denied(fn):
    """``fn()`` retried with backoff while a new grant still answers AccessDenied."""
    for attempt in range(_ATTEMPTS):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == _ATTEMPTS - 1:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError("unreachable")


def _denial(fn, undo):
    """``(code, decision text)`` of the refusal ``fn()`` raises; a success runs ``undo`` and fails."""
    try:
        result = fn()
    except ClientError as exc:
        code = exc.response["Error"].get("Code")
        message = exc.response["Error"].get("Message") or ""
        found = _POINTER.search(message)
        return code, message[:found.start()] if found else message
    undo(result)
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _error(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _delete_policy(iam, arn):
    try:
        iam.delete_policy(PolicyArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _delete_role(iam, role_name, policy_name):
    for undo in (lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name),
                 lambda: iam.delete_role(RoleName=role_name)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _create_as(ctx, session_cf, cf, name, template, **kw):
    """CreateStack signed by the session; the delete, signed by the caller, is registered first."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = _retry_denied(lambda: session_cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}],
        Capabilities=["CAPABILITY_NAMED_IAM"], **kw)["StackId"])
    return created["StackId"]


def _assert_stack_arn(ctx, partition, name, stack_id):
    """``stack_id`` is the ARN of stack ``name`` in this account and Region, ending in a UUID."""
    want = (rf"arn:{re.escape(partition)}:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
            rf"stack/{re.escape(name)}/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-"
            rf"[0-9a-f]{{12}}")
    assert re.fullmatch(want, stack_id), (
        f"StackId of shape {re.sub(r'[0-9]', '9', stack_id)!r} is not the ARN of stack {name}")


def _policy_or_none(iam, arn):
    """GetPolicy's Policy, or None while IAM does not list the new policy yet."""
    try:
        return iam.get_policy(PolicyArn=arn)["Policy"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
        return None


def _deployed(cf, iam, stack_id, partition, account, policy_name):
    """Wait for the stack; assert IAM holds the policy its Ref names, with the templated document."""
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    arn = f"arn:{partition}:iam::{account}:policy/{policy_name}"
    out = stack_outputs(cf, stack_id)
    policy = until(lambda: _policy_or_none(iam, arn), lambda p: p is not None)
    assert (out["PolicyArn"], policy["Arn"]) == (arn, arn), (
        f"Ref {out['PolicyArn']!r}, IAM Arn {policy['Arn']!r}, expected {arn!r}"
    )
    doc = iam.get_policy_version(
        PolicyArn=arn, VersionId=policy["DefaultVersionId"])["PolicyVersion"]["Document"]
    want = _grant(partition, account, policy_name)
    assert doc == want, f"policy document {doc!r}, expected {want!r}"
    return arn


@tags("axis:rejection", "cap:c7", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A grant conditioned on aws:ViaAWSService admits stack provisioning but denies the direct call.

    With no stack role and with the caller's role as the stack role, CloudFormation creates and
    deletes the policy; the same session calling CreatePolicy itself gets AccessDenied.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/fas-requests-and-permission-evaluation.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    role_name = ctx.unique_name("sim2real-xsvc-fas-r-")
    prefix = ctx.unique_name("sim2real-xsvc-fas-p-")
    inline = "sim2real-via-service-only"
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
             "Action": "sts:AssumeRole"},
            {"Effect": "Allow", "Principal": {"Service": "cloudformation.amazonaws.com"},
             "Action": "sts:AssumeRole"},
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": role_name}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role_name, inline))
    want_role = f"arn:{partition}:iam::{ctx.account}:role/{role_name}"
    assert role_arn == want_role, "CreateRole Arn is not the ARN of the role it named"
    iam.put_role_policy(RoleName=role_name, PolicyName=inline, PolicyDocument=json.dumps(
        _caller_policy(partition, ctx.account, role_name, prefix)))

    creds = _retry_denied(lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"])
    keys = {"aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"]}
    assert all(isinstance(v, str) and v for v in keys.values()), "session credentials are empty"
    session_cf = ctx.client("cloudformation", creds=keys)
    session_iam = ctx.client("iam", creds=keys)
    # The session's grant is in force once a call it allows unconditionally succeeds.
    _retry_denied(lambda: session_cf.validate_template(TemplateBody=_template(prefix + "-probe")))

    # The direct call: the same session, the same action and resource pattern, no AWS service.
    direct = f"{prefix}-direct"
    direct_arn = f"arn:{partition}:iam::{ctx.account}:policy/{direct}"
    principal = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}"
    got = _denial(
        lambda: session_iam.create_policy(PolicyName=direct, PolicyDocument=json.dumps(
            _grant(partition, ctx.account, direct))),
        lambda _r: ctx.on_cleanup(lambda: _delete_policy(iam, direct_arn)),
    )
    want = ("AccessDenied",
            f"User: {principal} is not authorized to perform: iam:CreatePolicy on resource: "
            f"policy {direct} because no identity-based policy allows the iam:CreatePolicy action")
    assert got == want, f"direct CreatePolicy answered {got!r}, expected {want!r}"
    got = _error(lambda: iam.get_policy(PolicyArn=direct_arn))
    assert got == ("NoSuchEntity", f"Policy {direct_arn} was not found."), (
        f"reading the refused policy answered {got!r}")

    # No stack role: CloudFormation acts with the caller's credentials through a forward session.
    plain = f"{prefix}-norole"
    plain_stack = ctx.unique_name("sim2real-xsvc-fas-s1-")
    plain_id = _create_as(ctx, session_cf, cf, plain_stack, _template(plain))
    _assert_stack_arn(ctx, partition, plain_stack, plain_id)
    plain_arn = _deployed(cf, iam, plain_id, partition, ctx.account, plain)
    no_role = cf.describe_stacks(StackName=plain_id)["Stacks"][0].get("RoleARN")
    assert no_role is None, "the stack created without a role reports a RoleARN"

    # The caller's role as the stack role: CloudFormation assumes it, again through a forward session.
    roled = f"{prefix}-role"
    roled_stack = ctx.unique_name("sim2real-xsvc-fas-s2-")
    roled_id = _create_as(ctx, session_cf, cf, roled_stack, _template(roled), RoleARN=role_arn)
    _assert_stack_arn(ctx, partition, roled_stack, roled_id)
    roled_arn = _deployed(cf, iam, roled_id, partition, ctx.account, roled)
    stack_role = cf.describe_stacks(StackName=roled_id)["Stacks"][0].get("RoleARN")
    assert stack_role == role_arn, f"stack RoleARN {stack_role!r}, expected the caller's role"

    # The session deletes both stacks: through the stack role, then with no stack role, where
    # the policy's delete is again allowed only as a call CloudFormation makes for the session.
    for stack_id, arn in ((roled_id, roled_arn), (plain_id, plain_arn)):
        delete_stack(session_cf, stack_id)
        until_raises(lambda a=arn: iam.get_policy(PolicyArn=a))
        got = _error(lambda a=arn: iam.get_policy(PolicyArn=a))
        assert got == ("NoSuchEntity", f"Policy {arn} was not found."), (
            f"reading the policy after its stack's delete answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
