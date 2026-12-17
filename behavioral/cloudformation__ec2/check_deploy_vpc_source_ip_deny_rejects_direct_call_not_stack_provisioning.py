"""deploy-vpc-source-ip-deny-rejects-direct-call-not-stack-provisioning."""
from __future__ import annotations

import json
import re
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-vpc-source-ip-deny-rejects-direct-call-not-stack-provisioning"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline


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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the role, the template, then run(). ----

_CIDR = "10.73.0.0/16"
_DENY_SID = "DenyEc2FromCallerAddress"
_DENIAL_TAIL = re.compile(
    r" Go to (?P<url>\S+) for complete details, or call the GetRequestAuthorizationDetails API "
    r"with the following authorization id: (?P<auth>[0-9a-z]+)\. "
    r"Encoded authorization failure message: (?P<encoded>[A-Za-z0-9_-]+)")
_READ_DENIAL_TAIL = re.compile(
    r" Go to (?P<url>\S+) for complete details, or call the GetRequestAuthorizationDetails API "
    r"with the following authorization id: (?P<auth>[0-9a-z]+)")
#: IAM changes expose no readiness signal; their first use is retried within this bound.
_PROPAGATION_S = 240.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless with a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _policy(cidrs, with_deny):
    """Stack and VPC calls allowed; with ``with_deny``, EC2 calls sent directly from ``cidrs`` denied."""
    statements = [
        {"Effect": "Allow", "Resource": "*", "Action": [
            "cloudformation:CreateStack", "cloudformation:DescribeStacks",
            "cloudformation:DescribeStackEvents", "cloudformation:TagResource"]},
        {"Effect": "Allow", "Resource": "*", "Action": [
            "ec2:CreateVpc", "ec2:DescribeVpcs", "ec2:DescribeVpcAttribute",
            "ec2:ModifyVpcAttribute", "ec2:CreateTags", "ec2:CreateVpcEncryptionControl",
            "ec2:DescribeVpcEncryptionControls", "ec2:DescribeNetworkAcls",
            "ec2:DescribeSecurityGroups"]},
    ]
    if with_deny:
        statements.append({"Sid": _DENY_SID, "Effect": "Deny", "Action": "ec2:*",
                           "Resource": "*",
                           "Condition": {"IpAddress": {"aws:SourceIp": list(cidrs)},
                                         "Bool": {"aws:ViaAWSService": "false"}}})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _template(tag_value):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Vpc": {"Type": "AWS::EC2::VPC", "Properties": {
            "CidrBlock": _CIDR,
            "Tags": [{"Key": "sim2real-vpc", "Value": tag_value}],
        }}},
        "Outputs": {"VpcId": {"Value": {"Ref": "Vpc"}}},
    })


def _session(ctx, sts, role_arn):
    """Clients signed as a session of the role, retried while the new role propagates."""
    deadline = time.monotonic() + _PROPAGATION_S
    while True:
        try:
            creds = sts.assume_role(RoleArn=role_arn,
                                    RoleSessionName="sim2real-ipdeny")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    keys = {"aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"]}
    return ctx.client("cloudformation", creds=keys), ctx.client("ec2", creds=keys)


def _refusal(fn, undo):
    """``(code, message)`` of the error ``fn()`` raises; a success registers ``undo`` and raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    undo(result)
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _await_session(cf_as_role, stack):
    """Read until CloudFormation accepts the new session: the stack is reported absent."""
    deadline, pause = time.monotonic() + _PROPAGATION_S, 2.0
    while True:
        try:
            cf_as_role.describe_stacks(StackName=stack)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {stack} does not exist"):
                return
            if err.get("Code") != "InvalidClientTokenId" or time.monotonic() > deadline:
                raise
        else:
            raise AssertionError(f"stack {stack} exists before the check created it")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _await_deny(ec2_as_role, tag):
    """Read until the role's policy is in force: its own DescribeVpcs meets the explicit deny."""
    deadline, pause = time.monotonic() + _PROPAGATION_S, 2.0
    while True:
        try:
            ec2_as_role.describe_vpcs(Filters=[{"Name": "tag:sim2real", "Values": [tag]}])
            seen = "allowed"
        except ClientError as exc:
            seen = exc.response["Error"].get("Message", "")
            if "with an explicit deny" in seen:
                return
            if exc.response["Error"].get("Code") != "UnauthorizedOperation":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the role's deny was not in force after {_PROPAGATION_S}s: "
                                 f"{seen[:160]!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A deny on the caller's source address limited to direct calls (aws:ViaAWSService false)
    refuses the caller's own EC2 calls, yet a stack it creates still provisions its VPC.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/control-access-with-iam.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    ec2 = ctx.client("ec2")
    cf = ctx.client("cloudformation")
    cidrs = ctx.ingress_cidrs()
    role = ctx.unique_name("sim2real-xsvc-ipdeny-")
    stack = ctx.unique_name("sim2real-xsvc-ipdeny-stack-")
    direct_tag = ctx.unique_name("sim2real-xsvc-ipdeny-direct-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": ctx.account},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": role}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="stack-and-vpc",
                        PolicyDocument=_policy(cidrs, with_deny=True))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role,
                                                            PolicyName="stack-and-vpc"),
                             "NoSuchEntity"))
    cf_as_role, ec2_as_role = _session(ctx, sts, role_arn)
    partition = role_arn.split(":")[1]
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/sim2real-ipdeny"

    # The refusal: the role's own CreateVpc from the caller's address meets the explicit deny.
    def direct_create():
        return ec2_as_role.create_vpc(CidrBlock=_CIDR, TagSpecifications=[{
            "ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": direct_tag}]}])

    head = (f"You are not authorized to perform this operation. User: {session_arn} is not "
            f"authorized to perform: ec2:CreateVpc on resource: "
            f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:vpc/* with an explicit deny in an "
            f"identity-based policy.")

    def undo_direct(result):
        vpc = result["Vpc"]["VpcId"]
        ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    _await_deny(ec2_as_role, direct_tag)
    code, message = _refusal(direct_create, undo_direct)
    parts = _DENIAL_TAIL.fullmatch(message[len(head):])
    assert parts is not None, f"direct CreateVpc refusal: unexpected message {message!r}"
    url = urllib.parse.urlsplit(parts["url"])
    want_message = (
        f"{head} Go to {parts['url']} for complete details, or call the "
        f"GetRequestAuthorizationDetails API with the following authorization id: "
        f"{parts['auth']}. Encoded authorization failure message: {parts['encoded']}")
    assert (code, message) == ("UnauthorizedOperation", want_message), (
        f"direct CreateVpc: expected UnauthorizedOperation with an explicit-deny message, "
        f"got {(code, message)!r}"
    )
    link = (url.scheme, urllib.parse.parse_qs(url.query).get("region"), url.fragment)
    assert link == ("https", [ctx.region], f"/authorization-details/{parts['auth']}"), (
        f"the refusal's details link: {link!r}"
    )
    decoded = json.loads(sts.decode_authorization_message(
        EncodedMessage=parts["encoded"])["DecodedMessage"])
    verdict = (decoded.get("allowed"), decoded.get("explicitDeny"),
               decoded["context"].get("action"),
               [m.get("statementId") for m in decoded.get("matchedStatements", {}).get("items", [])])
    assert verdict == (False, True, "CreateVpc", [_DENY_SID]), (
        f"decoded refusal: expected the {_DENY_SID} deny of CreateVpc, got {verdict!r}"
    )
    direct = paginate(ec2, "describe_vpcs", "Vpcs",
                      Filters=[{"Name": "tag:sim2real", "Values": [direct_tag]}])
    assert direct == [], f"a refused CreateVpc must create no VPC, found {direct!r}"

    # Positive control: the same session's stack provisions a VPC; CloudFormation's EC2 calls on
    # the caller's behalf are made through an AWS service, so the deny does not apply to them.
    _await_session(cf_as_role, stack)
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, stack, created.get("StackId")))
    created["StackId"] = cf_as_role.create_stack(
        StackName=stack, TemplateBody=_template(stack),
        Tags=[{"Key": "sim2real", "Value": stack}])["StackId"]
    stack_id = created["StackId"]
    status = wait_stack(cf_as_role, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack under the source-address deny ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id))!r}"
    )
    vpc_id = stack_outputs(cf, stack_id)["VpcId"]
    vpcs = paginate(ec2, "describe_vpcs", "Vpcs",
                    Filters=[{"Name": "tag:sim2real-vpc", "Values": [stack]}])
    got = [(v["VpcId"], v["CidrBlock"]) for v in vpcs]
    assert got == [(vpc_id, _CIDR)], f"VPC of the stack: expected {[(vpc_id, _CIDR)]!r}, got {got!r}"

    # The deny still holds for the caller: its own read of that VPC is refused.
    read_head = (f"You are not authorized to perform this operation. User: {session_arn} is not "
                 f"authorized to perform: ec2:DescribeVpcs with an explicit deny in an "
                 f"identity-based policy.")
    code, message = _refusal(lambda: ec2_as_role.describe_vpcs(VpcIds=[vpc_id]), lambda r: None)
    read = _READ_DENIAL_TAIL.fullmatch(message[len(read_head):])
    assert read is not None, f"the caller's DescribeVpcs refusal: unexpected message {message!r}"
    want_read = (
        f"{read_head} Go to {read['url']} for complete details, or call the "
        f"GetRequestAuthorizationDetails API with the following authorization id: {read['auth']}")
    assert (code, message) == ("UnauthorizedOperation", want_read), (
        f"the caller's DescribeVpcs of the stack's VPC: got {(code, message)!r}"
    )
    read_url = urllib.parse.urlsplit(read["url"])
    assert read_url.fragment == f"/authorization-details/{read['auth']}", (
        f"the read refusal's details link names another authorization: {read_url.fragment!r}"
    )

    # Restore: without the deny the identical read succeeds.
    iam.put_role_policy(RoleName=role, PolicyName="stack-and-vpc",
                        PolicyDocument=_policy(cidrs, with_deny=False))
    deadline = time.monotonic() + _PROPAGATION_S
    while True:
        try:
            seen = ec2_as_role.describe_vpcs(VpcIds=[vpc_id])["Vpcs"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnauthorizedOperation" or (
                    time.monotonic() > deadline):
                raise
            time.sleep(2)
    assert [v["VpcId"] for v in seen] == [vpc_id], f"read after lifting the deny: {seen!r}"

    delete_stack(cf, stack_id)
    expect_error(lambda: ec2.describe_vpcs(VpcIds=[vpc_id]), "InvalidVpcID.NotFound",
                 f"The vpc ID '{vpc_id}' does not exist")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
