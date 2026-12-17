"""describe-vpcs-missing-permission-outranks-an-invalid-filter."""
from __future__ import annotations

import json
import re
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-vpcs-missing-permission-outranks-an-invalid-filter"
GROUP = "precedence"
SERVICES = ["ec2", "iam"]

_CIDR = "10.95.0.0/16"
_BAD_FILTER = "owner-account"
_ACTION = "ec2:DescribeVpcs"
#: A new inline grant has no readiness signal; its first use is retried within this bound.
_GRANT_S = 300.0
#: The tail AWS appends to an authorization refusal: a console link and a per-request id.
_DETAILS = re.compile(
    r" Go to (?P<link>\S+) for complete details, or call the GetRequestAuthorizationDetails "
    r"API with the following authorization id: (?P<auth>[0-9a-z]+)")


def _teardown(undo, *not_found: str):
    """Run ``undo`` as a cleanup; any failure except one of ``not_found`` propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; it raises when ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, DescribeVpcs answered {answer!r}")


def _assume(sts, role_arn: str) -> tuple[dict, str]:
    """A session on the role and its assumed-role ARN, retried while the trust propagates."""
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="precedence")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
            continue
        c = got["Credentials"]
        return ({"aws_access_key_id": c["AccessKeyId"],
                 "aws_secret_access_key": c["SecretAccessKey"],
                 "aws_session_token": c["SessionToken"]}, got["AssumedRoleUser"]["Arn"])
    raise AssertionError("the role could not be assumed")


@tags("axis:precedence", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """For a role without ec2:DescribeVpcs, a request with an unknown filter is refused as
    UnauthorizedOperation, not InvalidParameterValue; granting the action exposes the filter error.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/errors-overview.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=[{
        "ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": CHECK}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    role = ctx.unique_name("sim2real-xsvc-noperm-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    creds, session_arn = _assume(sts, role_arn)
    caller = ctx.client("ec2", creds=creds)
    bad = [{"Name": _BAD_FILTER, "Values": [ctx.account]}]

    # Both breaks at once: no permission and an unknown filter. Authorization answers first.
    code, message = _refused(lambda: caller.describe_vpcs(Filters=bad))
    head = (f"You are not authorized to perform this operation. User: {session_arn} is not "
            f"authorized to perform: {_ACTION} because no identity-based policy allows the "
            f"{_ACTION} action.")
    tail = _DETAILS.fullmatch(message[len(head):]) if message.startswith(head) else None
    assert tail is not None, f"the denied request answered {code!r} with {message!r}"
    want = (f"{head} Go to {tail['link']} for complete details, or call the "
            f"GetRequestAuthorizationDetails API with the following authorization id: "
            f"{tail['auth']}")
    assert (code, message) == ("UnauthorizedOperation", want), (
        f"with no grant and an unknown filter: expected UnauthorizedOperation, got "
        f"{(code, message)!r}"
    )
    link = urllib.parse.urlsplit(tail["link"])
    shape = (link.scheme, urllib.parse.parse_qs(link.query).get("region"), link.fragment)
    assert shape == ("https", [ctx.region], f"/authorization-details/{tail['auth']}"), (
        f"the refusal's details link has scheme, region and fragment {shape!r}"
    )

    # Grant the one action; the legal request then selects the VPC.
    iam.put_role_policy(RoleName=role, PolicyName="describe-vpcs", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _ACTION, "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="describe-vpcs"), "NoSuchEntity"))
    deadline = time.monotonic() + min(_GRANT_S, (ctx.time_left() or 600.0) / 2)
    pause = 2.0
    while True:
        try:
            seen = caller.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Vpcs"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnauthorizedOperation":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"{_ACTION} was not granted within {_GRANT_S:.0f}s") from exc
            time.sleep(pause)
            pause = min(pause * 1.5, 15.0)
    assert [v["VpcId"] for v in seen] == [vpc], f"the granted read selected {seen!r}"

    # The same unknown-filter request now reaches validation.
    after = _refused(lambda: caller.describe_vpcs(Filters=bad))
    assert after == ("InvalidParameterValue", f"The filter '{_BAD_FILTER}' is invalid"), (
        f"with the grant in place, the unknown filter answered {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
