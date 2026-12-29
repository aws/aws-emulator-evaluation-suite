"""list-management-cidr-ranges-grant-on-account-arn-pattern-denied-grant-on-star-lists."""
from __future__ import annotations

import ipaddress
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-management-cidr-ranges-grant-on-account-arn-pattern-denied-grant-on-star-lists"
GROUP = "authorization"
SERVICES = ["iam", "workspaces"]

# A role or policy IAM has not finished distributing is refused with one of these.
_NOT_YET = ("AccessDenied", "AccessDeniedException", "InvalidClientTokenId")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _patiently(ctx, call, what: str):
    """``call()`` retried with backoff, at most eight tries, while new IAM state settles."""
    delay = 2.0
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            settling = exc.response["Error"]["Code"] in _NOT_YET
            if not settling or attempt == 7 or (ctx.time_left() or 900.0) < 60:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError(f"{what} never ran")


def _caller(ctx, iam, sts, label: str, statements: list) -> tuple[str, object]:
    """A role of this account holding ``statements`` inline, and a WorkSpaces client signed as it."""
    role = ctx.unique_name(f"sim2real-wscidr-{label}-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="grant", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="grant"), "NoSuchEntity"))
    creds = _patiently(ctx, lambda: sts.assume_role(
        RoleArn=arn, RoleSessionName=label, DurationSeconds=900)["Credentials"],
        f"assuming the {label} role")
    ws = ctx.client("workspaces", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    # Every role may list connection aliases; once that passes, its policy is in force.
    _patiently(ctx, lambda: ws.describe_connection_aliases(Limit=1),
               f"the {label} role's unscoped read")
    return f"arn:{arn.split(':')[1]}:sts::{ctx.account}:assumed-role/{role}/{label}", ws


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAvailableManagementCidrRanges authorizes against no resource ARN: a grant on the
    account's WorkSpaces ARN pattern is refused with AccessDeniedException, while the same grant
    on "*" lists ranges inside the requested block, and the denial names no resource.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    pattern = f"arn:{partition}:workspaces:{ctx.region}:{ctx.account}:*"

    def grant(resource: str) -> list:
        return [
            {"Effect": "Allow", "Action": "workspaces:ListAvailableManagementCidrRanges",
             "Resource": resource},
            {"Effect": "Allow", "Action": "workspaces:DescribeConnectionAliases",
             "Resource": "*"},
        ]

    _, star = _caller(ctx, iam, sts, "star", grant("*"))
    pattern_session, scoped = _caller(ctx, iam, sts, "pattern", grant(pattern))

    block = ipaddress.ip_network("10.0.0.0/8")
    listed = star.list_available_management_cidr_ranges(
        ManagementCidrRangeConstraint=str(block), MaxResults=5)["ManagementCidrRanges"]
    assert 1 <= len(listed) <= 5, f"the grant on '*' listed {len(listed)} range(s) of 10.0.0.0/8"
    outside = [c for c in listed if not ipaddress.ip_network(c).subnet_of(block)]
    assert outside == [], f"ranges outside the requested block were listed: {outside!r}"

    code, message = _refusal(lambda: scoped.list_available_management_cidr_ranges(
        ManagementCidrRangeConstraint=str(block), MaxResults=5))
    assert code == "AccessDeniedException", (
        f"the grant on the account ARN pattern gave {code!r}: {message!r}")
    expected = (f"User: {pattern_session} is not authorized to perform: "
                f"workspaces:ListAvailableManagementCidrRanges because no identity-based policy allows the workspaces:ListAvailableManagementCidrRanges "
                f"action")
    assert message == expected, f"the denial read {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
