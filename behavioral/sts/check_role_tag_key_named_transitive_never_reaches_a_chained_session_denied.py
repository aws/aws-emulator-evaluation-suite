"""role-tag-key-named-transitive-never-reaches-a-chained-session-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-tag-key-named-transitive-never-reaches-a-chained-session-denied"
GROUP = "session-tags"
SERVICES = ["sts"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_KEY = "Tier"
_VALUE = "gold"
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


def _tier_gated_get_role(role_arn: str) -> dict:
    """GetRole on ``role_arn`` for a principal whose Tier principal tag is gold, and no other."""
    return {
        "Effect": "Allow",
        "Action": "iam:GetRole",
        "Resource": role_arn,
        "Condition": {"StringEquals": {f"aws:PrincipalTag/{_KEY}": _VALUE}},
    }


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role tag cannot be made transitive: TransitiveTagKeys naming only a role tag's key is
    accepted, yet the chained session lacks the tag and its tag-gated GetRole is AccessDenied,
    while the same key and value sent as a transitive session tag are granted.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    first = ctx.unique_name("sim2real-rtk1-")
    second = ctx.unique_name("sim2real-rtk2-")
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
        Tags=_MARK + [{"Key": _KEY, "Value": _VALUE}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, first), "NoSuchEntity"))
    iam.put_role_policy(RoleName=first, PolicyName="hop", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["sts:AssumeRole", "sts:TagSession"],
             "Resource": second_arn},
            _tier_gated_get_role(first_arn),
        ],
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
            Tags=_MARK,
        ),
        "the second role was never created trusting the first role", "MalformedPolicyDocument",
    )
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, second), "NoSuchEntity"))
    iam.put_role_policy(RoleName=second, PolicyName="read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [_tier_gated_get_role(second_arn)],
    }))

    # Positive control: the key and value resent as a transitive session tag reach hop two.
    tagged_one = _granted(
        lambda: sts.assume_role(
            RoleArn=first_arn, RoleSessionName="session-tag",
            Tags=[{"Key": _KEY, "Value": _VALUE}], TransitiveTagKeys=[_KEY],
        ),
        "the first role never became assumable", "AccessDenied",
    )
    tagged_two = _granted(
        lambda: _as(ctx, "sts", tagged_one).assume_role(
            RoleArn=second_arn, RoleSessionName="session-tag-hop"
        ),
        "the second role never became assumable from the first role's session", "AccessDenied",
    )
    granted = _granted(
        lambda: _as(ctx, "iam", tagged_two).get_role(RoleName=second),
        "a transitive Tier session tag never satisfied the second role's GetRole", "AccessDenied",
    )
    assert granted["Role"]["Arn"] == second_arn, (
        f"GetRole under the transitive session tag answered {granted['Role']['Arn']!r}"
    )

    # The break: only the role tag's key is named transitive; no session tag is passed.
    role_key_one = sts.assume_role(
        RoleArn=first_arn, RoleSessionName="role-tag-key", TransitiveTagKeys=[_KEY]
    )
    arn_one = role_key_one["AssumedRoleUser"]["Arn"]
    assert arn_one == f"arn:{partition}:sts::{ctx.account}:assumed-role/{first}/role-tag-key", (
        f"AssumeRole naming the role tag's key transitive answered the session {arn_one!r}"
    )
    # On its own session the role tag is still a principal tag.
    own = _granted(
        lambda: _as(ctx, "iam", role_key_one).get_role(RoleName=first),
        "the first role's tag never satisfied its own session's GetRole", "AccessDenied",
    )
    assert own["Role"]["Arn"] == first_arn, f"own GetRole answered {own['Role']['Arn']!r}"

    role_key_two = _as(ctx, "sts", role_key_one).assume_role(
        RoleArn=second_arn, RoleSessionName="role-tag-key-hop"
    )
    got = _denial(lambda: _as(ctx, "iam", role_key_two).get_role(RoleName=second))
    expected = (
        "AccessDenied",
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{second}/role-tag-key-hop is not "
        f"authorized to perform: iam:GetRole on resource: role {second} because no "
        "identity-based policy allows the iam:GetRole action",
    )
    assert got == expected, (
        f"a chained session whose parent named only a role tag transitive got {got!r} on the "
        f"Tier-gated GetRole, expected {expected!r}"
    )

    # The session-tagged chain is still granted the identical call afterwards.
    again = _as(ctx, "iam", tagged_two).get_role(RoleName=second)
    assert again["Role"]["Arn"] == second_arn, (
        f"the session-tagged chain's repeated GetRole answered {again['Role']['Arn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
