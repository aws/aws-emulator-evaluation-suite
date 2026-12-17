"""scoped-credentials-refuse-a-session-token-past-its-size-limit."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-credentials-refuse-a-session-token-past-its-size-limit"
GROUP = "credential-issuance"
SERVICES = ["sts"]

# The largest session token STS issues, the upper bound of MinimumSessionTokenSize.
_TOKEN_LIMIT = 4096
_TOO_LARGE = re.compile(
    r"^Serialized token too large for session\. Token size of (\d+) bytes exceeds the maximum "
    r"allowed limit of (\d+) bytes\.$"
)


def _refused(call) -> tuple[str, str, int]:
    """Code, message and HTTP status of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(
        f"the request was accepted instead of refused: SessionTokenSize {answer.get('SessionTokenSize')!r}"
    )


def _while_denied(ctx, call, attempts: int = 8):
    """Run ``call``, repeating it while IAM still answers AccessDenied for a fresh grant."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            left = ctx.time_left()
            left = 300.0 if left is None else left
            last = attempt == attempts - 1 or left < pause + 45
            if exc.response["Error"]["Code"] != "AccessDenied" or last:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _sts_as(ctx, creds: dict):
    return ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _bulky_policy() -> str:
    """A compact scope-down policy just under 2,048 characters of digest-named buckets, which pack poorly."""
    buckets: list[str] = []
    while True:
        name = "arn:aws:s3:::" + hashlib.sha256(f"bucket-{len(buckets)}".encode()).hexdigest()[:40]
        doc = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": buckets + [name]}]}
        if len(json.dumps(doc, separators=(",", ":"))) > 2048:
            break
        buckets.append(name)
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": buckets}]}
    return json.dumps(doc, separators=(",", ":"))


def _check_issued(answer: dict, label: str) -> int:
    """The issued token's reported size, checked against the token and its utilization percentage."""
    size = answer["SessionTokenSize"]
    token = answer["Credentials"]["SessionToken"]
    assert size == len(token), f"{label}: SessionTokenSize {size!r} for a {len(token)}-byte token"
    assert 0 < size <= _TOKEN_LIMIT, f"{label}: SessionTokenSize {size!r}"
    util = answer["SessionTokenUtilization"]
    assert util == size * 100 // _TOKEN_LIMIT, f"{label}: utilization {util!r} for {size} bytes"
    return size


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A scope-down policy that grows a tagged session's token past 4,096 bytes is refused as
    PackedPolicyTooLarge (400) stating both sizes; the same policy on an untagged session is issued."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-behav-scope-size-")

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop_role(name=role):
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_role)
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role}", f"role ARN has {len(role_arn)} chars"

    allow = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="narrow-own-session", PolicyDocument=json.dumps(allow))

    def _drop_inline(name=role):
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="narrow-own-session")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_inline)

    bulky = _bulky_policy()
    small = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}]})

    # An untagged session takes the bulky policy: the policy alone stays inside the limit.
    plain = _while_denied(
        ctx, lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="plain-session-0001")
    )["Credentials"]
    plain_sts = _sts_as(ctx, plain)
    plain_size = _check_issued(
        _while_denied(ctx, lambda: plain_sts.get_scoped_credentials(Policy=bulky)), "untagged + bulky"
    )

    # Six long session tags, each a 103-character key and a 256-character digest value.
    session_tags = [
        {"Key": f"label-{i:02d}-" + "t" * 94, "Value": hashlib.sha256(f"value-{i}".encode()).hexdigest() * 4}
        for i in range(6)
    ]
    tagged = sts.assume_role(RoleArn=role_arn, RoleSessionName="tags-session-0001", Tags=session_tags)
    packed = tagged["PackedPolicySize"]
    assert 0 < packed <= 100, f"PackedPolicySize {packed!r}"
    tagged_sts = _sts_as(ctx, tagged["Credentials"])

    # The legal neighbours on the tagged session: a small policy, and the same padded to exactly the limit.
    tagged_size = _check_issued(tagged_sts.get_scoped_credentials(Policy=small), "tagged + small")
    padded = tagged_sts.get_scoped_credentials(Policy=small, MinimumSessionTokenSize=_TOKEN_LIMIT)
    assert _check_issued(padded, "tagged + padded") == _TOKEN_LIMIT, (
        f"padding to {_TOKEN_LIMIT} gave SessionTokenSize {padded['SessionTokenSize']!r}"
    )
    assert padded["SessionTokenUtilization"] == 100, f"utilization {padded['SessionTokenUtilization']!r}"

    code, message, status = _refused(lambda: tagged_sts.get_scoped_credentials(Policy=bulky))
    sizes = _TOO_LARGE.match(message)
    stated = int(sizes.group(1)) if sizes else -1
    expected = (
        f"Serialized token too large for session. Token size of {stated} bytes exceeds the maximum "
        f"allowed limit of {_TOKEN_LIMIT} bytes."
    )
    assert (code, message, status) == ("PackedPolicyTooLarge", expected, 400), (
        f"the bulky policy on the tagged session gave {code!r} ({status}): {message!r}"
    )
    # The refused token holds both the tags and the bulky policy, so it outgrows either one alone.
    assert stated > _TOKEN_LIMIT and stated > max(plain_size, tagged_size), (
        f"refused token of {stated} bytes; untagged + bulky {plain_size}, tagged + small {tagged_size}"
    )

    # The refusal left the tagged session usable for a policy that fits.
    after = tagged_sts.get_scoped_credentials(Policy=small)
    assert _check_issued(after, "tagged + small again") == tagged_size, (
        f"SessionTokenSize {after['SessionTokenSize']!r} after the refusal, {tagged_size} before"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
