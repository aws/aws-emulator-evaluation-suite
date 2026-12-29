"""create-tags-grant-scoped-to-ip-group-arn-tags-that-group-other-arn-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-tags-grant-scoped-to-ip-group-arn-tags-that-group-other-arn-denied"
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
    role = ctx.unique_name(f"sim2real-wstag-{label}-")[:64]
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
    """A CreateTags grant whose Resource is an IP group's ARN lets the caller tag that group,
    and a grant naming another IP group's ARN is refused with AccessDeniedException; only the
    allowed tag is on the group afterwards.
    """
    admin = ctx.client("workspaces")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    group_id = admin.create_ip_group(
        GroupName=ctx.unique_name("sim2real-wstag-"), GroupDesc="sim2real tag scope",
        Tags=[{"Key": "sim2real", "Value": CHECK}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=group_id: admin.delete_ip_group(GroupId=g),
                             "ResourceNotFoundException"))
    assert group_id.startswith("wsipg-"), f"CreateIpGroup returned an id of form {group_id[:6]!r}"

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    prefix = f"arn:{partition}:workspaces:{ctx.region}:{ctx.account}:workspaceipgroup/"
    own_arn = prefix + group_id
    other_arn = prefix + "wsipg-" + "0" * 9

    def grant(resource: str) -> list:
        return [
            {"Effect": "Allow", "Action": "workspaces:CreateTags", "Resource": resource},
            {"Effect": "Allow", "Action": "workspaces:DescribeConnectionAliases",
             "Resource": "*"},
        ]

    _, own = _caller(ctx, iam, sts, "own", grant(own_arn))
    other_session, other = _caller(ctx, iam, sts, "other", grant(other_arn))

    own.create_tags(ResourceId=group_id, Tags=[{"Key": "scoped-to-this-group", "Value": "yes"}])

    code, message = _refusal(lambda: other.create_tags(
        ResourceId=group_id, Tags=[{"Key": "scoped-to-another-group", "Value": "no"}]))
    assert code == "AccessDeniedException", (
        f"tagging with a grant on another group's ARN gave {code!r}: {message!r}")
    expected = (f"User: {other_session} is not authorized to perform: workspaces:CreateTags on "
                f"resource: {own_arn} because no identity-based policy allows the "
                f"workspaces:CreateTags action")
    assert message == expected, f"the denial read {message!r}, expected {expected!r}"

    held: dict = {}
    for _ in range(10):  # a new tag may take a moment to show in DescribeTags
        held = {t["Key"]: t["Value"]
                for t in admin.describe_tags(ResourceId=group_id)["TagList"]}
        if "scoped-to-this-group" in held or (ctx.time_left() or 900.0) < 60:
            break
        time.sleep(2)
    assert held == {"sim2real": CHECK, "scoped-to-this-group": "yes"}, (
        f"the group holds {held!r}: the scoped grant's tag only should have been added")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
