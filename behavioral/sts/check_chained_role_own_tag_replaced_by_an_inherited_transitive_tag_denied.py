"""chained-role-own-tag-replaced-by-an-inherited-transitive-tag-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "chained-role-own-tag-replaced-by-an-inherited-transitive-tag-denied"
GROUP = "session-tags"
SERVICES = ["sts"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_KEY = "Tier"
_VALUE = "gold"
_ROLE_VALUE = "silver"
# AWS may append a per-request pointer to the denial's authorization details after this marker.
_POINTER = ". Go to https://"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denial(fn) -> tuple[str, str]:
    """(code, decision text) of the refusal ``fn`` raises, without the authorization pointer.

    A success raises instead, naming what came back.
    """
    try:
        result = fn()
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        head, sep, tail = message.partition(_POINTER)
        if sep:
            assert "GetRequestAuthorizationDetails" in tail, (
                f"the text after the decision is not an authorization pointer: {tail!r}"
            )
        return code, head.rstrip(".")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _granted(fn, what: str, *codes: str):
    """Call ``fn``, retrying the named codes while new IAM state propagates (10 tries, backoff)."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise AssertionError(f"{what}: {exc.response['Error']!r}") from exc
        time.sleep(min(1.5 * (attempt + 1), 8.0))  # poll-interval: IAM propagation backoff
    raise AssertionError("unreachable")


def _as(ctx, service: str, answer: dict):
    """A ``service`` client signing with the credentials of an AssumeRole answer."""
    c = answer["Credentials"]
    return ctx.client(service, creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })


def _drop_role(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _tier_gated(action: str, role_arn: str, value: str) -> dict:
    """``action`` on ``role_arn`` for a principal whose Tier principal tag is ``value`` only."""
    return {
        "Effect": "Allow",
        "Action": action,
        "Resource": role_arn,
        "Condition": {"StringEquals": {f"aws:PrincipalTag/{_KEY}": value}},
    }


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A transitive session tag inherited into a chained session replaces the second role's own
    tag of the same key: the role-tag-gated ListRoleTags is AccessDenied there and the
    inherited-value-gated GetRole granted, the reverse of a chain carrying no transitive tag.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    first = ctx.unique_name("sim2real-ttr1-")
    second = ctx.unique_name("sim2real-ttr2-")
    # Every ARN is built in the partition of the caller ARN AWS returns.
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    first_arn = f"arn:{partition}:iam::{ctx.account}:role/{first}"
    second_arn = f"arn:{partition}:iam::{ctx.account}:role/{second}"

    iam.create_role(
        RoleName=first,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                "Action": ["sts:AssumeRole", "sts:TagSession"],
            }],
        }),
        Tags=_MARK,
    )
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, first), "NoSuchEntity"))
    iam.put_role_policy(RoleName=first, PolicyName="hop", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["sts:AssumeRole", "sts:TagSession"],
                       "Resource": second_arn}],
    }))

    # A just-created role is refused as a trust principal until it propagates.
    _granted(
        lambda: iam.create_role(
            RoleName=second,
            AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"AWS": first_arn},
                    "Action": ["sts:AssumeRole", "sts:TagSession"],
                }],
            }),
            Tags=_MARK + [{"Key": _KEY, "Value": _ROLE_VALUE}],
        ),
        "the second role was never created trusting the first role", "MalformedPolicyDocument",
    )
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, second), "NoSuchEntity"))
    iam.put_role_policy(RoleName=second, PolicyName="read", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            _tier_gated("iam:GetRole", second_arn, _VALUE),
            _tier_gated("iam:ListRoleTags", second_arn, _ROLE_VALUE),
        ],
    }))

    # Control: with no transitive tag the second role's own tag is the session's principal tag.
    plain_one = _granted(
        lambda: sts.assume_role(RoleArn=first_arn, RoleSessionName="no-transitive"),
        "the first role never became assumable", "AccessDenied",
    )
    plain_two = _granted(
        lambda: _as(ctx, "sts", plain_one).assume_role(
            RoleArn=second_arn, RoleSessionName="no-transitive-hop"
        ),
        "the second role never became assumable from the first role's session", "AccessDenied",
    )
    plain_iam = _as(ctx, "iam", plain_two)
    listed = _granted(
        lambda: plain_iam.list_role_tags(RoleName=second),
        "the second role's own Tier tag never satisfied its ListRoleTags", "AccessDenied",
    )
    role_tags = {t["Key"]: t["Value"] for t in listed["Tags"]}
    assert role_tags.get(_KEY) == _ROLE_VALUE, f"ListRoleTags answered {listed['Tags']!r}"

    def get_role_denial(session: str):
        return (
            "AccessDenied",
            f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{second}/{session} is not "
            f"authorized to perform: iam:GetRole on resource: role {second} because no "
            "identity-based policy allows the iam:GetRole action",
        )

    got = _denial(lambda: plain_iam.get_role(RoleName=second))
    assert got == get_role_denial("no-transitive-hop"), (
        f"GetRole gated on the inherited value, in a chain with no transitive tag, got {got!r}"
    )

    # The inherited transitive tag replaces the second role's own Tier tag.
    tagged_one = sts.assume_role(
        RoleArn=first_arn, RoleSessionName="transitive",
        Tags=[{"Key": _KEY, "Value": _VALUE}], TransitiveTagKeys=[_KEY],
    )
    tagged_two = _as(ctx, "sts", tagged_one).assume_role(
        RoleArn=second_arn, RoleSessionName="transitive-hop"
    )
    tagged_iam = _as(ctx, "iam", tagged_two)
    granted = tagged_iam.get_role(RoleName=second)
    assert granted["Role"]["Arn"] == second_arn, (
        f"GetRole under the inherited transitive tag answered {granted['Role']['Arn']!r}"
    )
    refused = _denial(lambda: tagged_iam.list_role_tags(RoleName=second))
    expected = (
        "AccessDenied",
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{second}/transitive-hop is not "
        f"authorized to perform: iam:ListRoleTags on resource: role {second} because no "
        "identity-based policy allows the iam:ListRoleTags action",
    )
    assert refused == expected, (
        f"ListRoleTags gated on the role's own tag value, under an inherited transitive tag of "
        f"the same key, got {refused!r}, expected {expected!r}"
    )

    # The role's own tag is unchanged, and the untagged chain is still granted its read.
    still = plain_iam.list_role_tags(RoleName=second)
    kept = {t["Key"]: t["Value"] for t in still["Tags"]}
    assert kept.get(_KEY) == _ROLE_VALUE, f"the second role's tags became {still['Tags']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
