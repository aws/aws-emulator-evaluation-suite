"""chained-session-tag-redefining-an-inherited-transitive-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "chained-session-tag-redefining-an-inherited-transitive-key-rejected"
GROUP = "session-tags"
SERVICES = ["sts"]

_MARK = [{"Key": "sim2real", "Value": "chained-transitive-redefine"}]
_CLASH = (
    "One of the specified transitive tag keys can't be set because it conflicts with a "
    "transitive tag key from the calling session."
)
# What a new role, or the first call on freshly vended credentials, answers until it propagates.
_WARMING = ("AccessDenied", "InvalidClientTokenId")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _until_granted(fn, what: str):
    """Retry ``fn`` on AccessDenied while a new role or policy reaches STS; at most 10 tries."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _WARMING or attempt == 9:
                raise
        # IAM exposes no read reporting when a new role is assumable; back off and retry.
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{what}: never granted")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """In a role chain, a session tag whose key an inherited transitive tag already holds is
    refused, in either letter case, while a new key and an untagged hop are accepted."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
        }],
    })

    first = ctx.unique_name("sim2real-trc1-")
    second = ctx.unique_name("sim2real-trc2-")
    second_arn = f"arn:aws:iam::{ctx.account}:role/{second}"

    iam.create_role(RoleName=second, AssumeRolePolicyDocument=trust, Tags=_MARK)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=second), "NoSuchEntity"))

    iam.create_role(RoleName=first, AssumeRolePolicyDocument=trust, Tags=_MARK)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=first), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=first,
        PolicyName="chain-onward",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["sts:AssumeRole", "sts:TagSession"],
                "Resource": second_arn,
            }],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=first, PolicyName="chain-onward"), "NoSuchEntity"
    ))

    hop1 = _until_granted(
        lambda: sts.assume_role(
            RoleArn=f"arn:aws:iam::{ctx.account}:role/{first}",
            RoleSessionName="hop-one",
            Tags=[{"Key": "Project", "Value": "alpha"}, {"Key": "Stage", "Value": "one"}],
            TransitiveTagKeys=["Project"],
        ),
        "the first role never became assumable with session tags",
    )
    creds = hop1["Credentials"]
    chained = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    # Positive control: the chained hop with a key no transitive tag holds is accepted.
    fresh = _until_granted(
        lambda: chained.assume_role(
            RoleArn=second_arn,
            RoleSessionName="hop-two-fresh",
            Tags=[{"Key": "Stage", "Value": "two"}],
        ),
        "the chained hop with a non-inherited key was refused",
    )
    fresh_arn = fresh["AssumedRoleUser"]["Arn"]
    assert fresh_arn.endswith(f":assumed-role/{second}/hop-two-fresh"), (
        f"the accepted chained session has ARN suffix {fresh_arn.rsplit(':', 1)[-1]!r}"
    )

    for key in ("Project", "PROJECT"):
        got = _refusal(lambda key=key: chained.assume_role(
            RoleArn=second_arn,
            RoleSessionName="hop-two-clash",
            Tags=[{"Key": key, "Value": "beta"}],
        ))
        assert got == ("InvalidParameterValue", _CLASH), (
            f"a session tag {key!r} redefining the inherited transitive key gave {got!r}"
        )

    # The untagged hop is accepted again after the refusals: nothing in the chain was spoiled.
    plain = chained.assume_role(RoleArn=second_arn, RoleSessionName="hop-two-plain")
    assert plain["AssumedRoleUser"]["Arn"].endswith(f":assumed-role/{second}/hop-two-plain"), (
        f"the untagged chained session has ARN suffix "
        f"{plain['AssumedRoleUser']['Arn'].rsplit(':', 1)[-1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
