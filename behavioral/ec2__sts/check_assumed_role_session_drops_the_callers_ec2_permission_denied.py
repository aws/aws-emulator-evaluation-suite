"""assumed-role-session-drops-the-callers-ec2-permission-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assumed-role-session-drops-the-callers-ec2-permission-denied"
GROUP = "role-permissions"
SERVICES = ["ec2", "sts"]


def _discard_role(iam, name: str) -> None:
    """Delete the role's inline policies, then the role; an absent role is already gone."""
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _grant(iam, role: str, actions: list[str]) -> None:
    iam.put_role_policy(
        RoleName=role,
        PolicyName="session-actions",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
        }),
    )


def _role(ctx, iam, name: str, trust_statement: dict, actions: list[str]) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [trust_statement]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _discard_role(iam, n))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of length {len(arn)} that does not name role {name!r}"
    )
    _grant(iam, name, actions)
    return arn


def _once_effective(fn, code: str):
    """``fn()``, retried with backoff while a just-written policy still answers ``code``."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check, quoting it."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _expected_denial(head: str, message: str) -> str:
    """``head`` followed by the authorization-details sentence AWS appends; only the console link
    and the authorization id it mints per request are taken from ``message``."""
    _, _, after = message.partition(". Go to ")
    link, _, _ = after.partition(" for complete details")
    auth = message.rpartition(" ")[2]
    assert link.endswith(f"/authorization-details/{auth}"), (
        f"the refusal's details link does not point at its authorization id: {message!r}"
    )
    return (
        f"{head}. Go to {link} for complete details, or call the GetRequestAuthorizationDetails "
        f"API with the following authorization id: {auth}"
    )


def _session(ctx, svc: str, granted: dict):
    c = granted["Credentials"]
    return ctx.client(svc, region=ctx.region, creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A role session has only the assumed role's permissions: the EC2 action its caller may run is
    refused with UnauthorizedOperation, while the same chain into a role granted it is answered.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts", region=ctx.region)
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    root = f"arn:{partition}:iam::{ctx.account}:root"
    marker = ctx.unique_name("sim2real-xsvc-perm-")
    # Scoped to a tag nothing carries, so every read answers an empty list, never account state.
    scope = [{"Name": "tag:sim2real-probe", "Values": [marker]}]

    caller_name = ctx.unique_name("sim2real-xsvc-ec2-caller-")
    caller_arn = _role(ctx, iam, caller_name, {
        "Effect": "Allow", "Principal": {"AWS": root}, "Action": "sts:AssumeRole",
    }, ["ec2:DescribeVpcs", "sts:AssumeRole"])
    narrow_name = ctx.unique_name("sim2real-xsvc-ec2-narrow-")
    narrow_arn = _role(ctx, iam, narrow_name, {
        "Effect": "Allow", "Principal": {"AWS": root}, "Action": "sts:AssumeRole",
        "Condition": {"ArnEquals": {"aws:PrincipalArn": caller_arn}},
    }, ["ec2:DescribeSubnets"])
    wide_name = ctx.unique_name("sim2real-xsvc-ec2-wide-")
    wide_arn = _role(ctx, iam, wide_name, {
        "Effect": "Allow", "Principal": {"AWS": root}, "Action": "sts:AssumeRole",
        "Condition": {"ArnEquals": {"aws:PrincipalArn": caller_arn}},
    }, ["ec2:DescribeSubnets", "ec2:DescribeVpcs"])

    caller = _once_effective(lambda: sts.assume_role(
        RoleArn=caller_arn, RoleSessionName="caller"), "AccessDenied")
    caller_ec2 = _session(ctx, "ec2", caller)
    vpcs = _once_effective(lambda: caller_ec2.describe_vpcs(Filters=scope), "UnauthorizedOperation")
    assert vpcs["Vpcs"] == [], f"the caller's scoped DescribeVpcs returned {len(vpcs['Vpcs'])} VPCs"

    narrow = _once_effective(lambda: _session(ctx, "sts", caller).assume_role(
        RoleArn=narrow_arn, RoleSessionName="narrow"), "AccessDenied")
    narrow_arn_session = narrow["AssumedRoleUser"]["Arn"]
    assert re.fullmatch(
        rf"arn:{partition}:sts::{ctx.account}:assumed-role/{re.escape(narrow_name)}/narrow",
        narrow_arn_session,
    ), f"the chained session ARN has length {len(narrow_arn_session)} and does not name the role"
    narrow_ec2 = _session(ctx, "ec2", narrow)

    subnets = _once_effective(lambda: narrow_ec2.describe_subnets(Filters=scope),
                              "UnauthorizedOperation")
    assert subnets["Subnets"] == [], (
        f"the session's scoped DescribeSubnets returned {len(subnets['Subnets'])} subnets"
    )

    code, message = _refusal(lambda: narrow_ec2.describe_vpcs(Filters=scope))
    head = (
        f"You are not authorized to perform this operation. User: {narrow_arn_session} is not "
        "authorized to perform: ec2:DescribeVpcs because no identity-based policy allows the "
        "ec2:DescribeVpcs action"
    )
    assert (code, message) == ("UnauthorizedOperation", _expected_denial(head, message)), (
        f"DescribeVpcs with the assumed role's session gave {code!r}: {message!r}"
    )

    again = caller_ec2.describe_vpcs(Filters=scope)
    assert again["Vpcs"] == [], "the caller's own credentials lost DescribeVpcs after the chain"

    # The twin: the same chain into a role that is granted the action answers it.
    wide = _once_effective(lambda: _session(ctx, "sts", caller).assume_role(
        RoleArn=wide_arn, RoleSessionName="wide"), "AccessDenied")
    wide_ec2 = _session(ctx, "ec2", wide)
    twin = _once_effective(lambda: wide_ec2.describe_vpcs(Filters=scope), "UnauthorizedOperation")
    assert twin["Vpcs"] == [], f"the twin session's DescribeVpcs returned {len(twin['Vpcs'])} VPCs"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
