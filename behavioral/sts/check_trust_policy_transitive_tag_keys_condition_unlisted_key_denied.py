"""trust-policy-transitive-tag-keys-condition-unlisted-key-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trust-policy-transitive-tag-keys-condition-unlisted-key-denied"
GROUP = "session-tags"
SERVICES = ["sts"]

_LABEL = [{"Key": "sim2real", "Value": "transitive-keys-condition"}]
_SESSION_TAGS = [{"Key": "Project", "Value": "orchid"}, {"Key": "Team", "Value": "kestrel"}]
# What a new role, or the first call on freshly vended credentials, answers until it propagates.
_WARMING = ("AccessDenied", "InvalidClientTokenId")


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; a failure other than the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denial(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; raises itself when ``fn`` succeeds."""
    try:
        out = fn()
    except ClientError as exc:
        message = exc.response["Error"].get("Message", "")
        # A denial may end with a pointer to its per-request authorization details; the
        # decision itself is the text before that pointer.
        decision, _, _ = message.partition(". Go to https://")
        return exc.response["Error"]["Code"], decision
    raise AssertionError(f"expected AssumeRole to be denied, it returned {sorted(out)!r}")


def _granted(fn, what: str):
    """Call ``fn``, retrying AccessDenied while new roles reach STS (10 attempts, backoff)."""
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _WARMING or attempt == 9:
                raise
        # No IAM read reports when a new role's trust policy is in effect; back off and retry.
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what}: never granted")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A trust policy's ForAllValues sts:TransitiveTagKeys condition on sts:TagSession denies
    AssumeRole naming any other transitive key, while listed keys, no transitive keys and an
    unconditioned twin role are accepted."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    root = f"arn:aws:iam::{ctx.account}:root"

    caller = ctx.unique_name("sim2real-tkc-")
    listed = ctx.unique_name("sim2real-tkl-")
    twin = ctx.unique_name("sim2real-tkt-")
    listed_arn = f"arn:aws:iam::{ctx.account}:role/{listed}"
    twin_arn = f"arn:aws:iam::{ctx.account}:role/{twin}"

    iam.create_role(
        RoleName=listed,
        Tags=_LABEL,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"AWS": root}, "Action": "sts:AssumeRole"},
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": root},
                    "Action": "sts:TagSession",
                    "Condition": {
                        "ForAllValues:StringEquals": {"sts:TransitiveTagKeys": ["Project"]}
                    },
                },
            ],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=listed), "NoSuchEntity"))

    open_trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": root},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
        }],
    })
    iam.create_role(RoleName=twin, AssumeRolePolicyDocument=open_trust, Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=twin), "NoSuchEntity"))

    iam.create_role(RoleName=caller, AssumeRolePolicyDocument=open_trust, Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=caller), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=caller,
        PolicyName="assume-targets",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["sts:AssumeRole", "sts:TagSession"],
                "Resource": [listed_arn, twin_arn],
            }],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=caller, PolicyName="assume-targets"),
        "NoSuchEntity",
    ))

    session = "tk-caller"
    vended = _granted(
        lambda: sts.assume_role(
            RoleArn=f"arn:aws:iam::{ctx.account}:role/{caller}", RoleSessionName=session
        ),
        "the calling role never became assumable",
    )["Credentials"]
    as_caller = ctx.client("sts", creds={
        "aws_access_key_id": vended["AccessKeyId"],
        "aws_secret_access_key": vended["SecretAccessKey"],
        "aws_session_token": vended["SessionToken"],
    })

    def assume(role_arn, name, transitive):
        extra = {} if transitive is None else {"TransitiveTagKeys": transitive}
        return as_caller.assume_role(
            RoleArn=role_arn, RoleSessionName=name, Tags=_SESSION_TAGS, **extra
        )

    ok = _granted(lambda: assume(listed_arn, "listed-key", ["Project"]),
                  "the listed transitive key was refused")
    assert ok["AssumedRoleUser"]["Arn"].endswith(f":assumed-role/{listed}/listed-key"), (
        f"listed-key session ARN ends {ok['AssumedRoleUser']['Arn'].rsplit(':', 1)[-1]!r}"
    )
    other = _granted(lambda: assume(twin_arn, "twin-team", ["Team"]),
                     "the unconditioned twin refused a Team transitive key")
    assert other["AssumedRoleUser"]["Arn"].endswith(f":assumed-role/{twin}/twin-team"), (
        f"twin session ARN ends {other['AssumedRoleUser']['Arn'].rsplit(':', 1)[-1]!r}"
    )

    expected = (
        "AccessDenied",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{caller}/{session} is not authorized "
        f"to perform: sts:TagSession on resource: {listed_arn}",
    )
    for transitive in (["Team"], ["Project", "Team"]):
        got = _denial(lambda t=transitive: assume(listed_arn, "unlisted-key", t))
        assert got == expected, (
            f"TransitiveTagKeys={transitive!r} against the conditioned role gave {got!r}, "
            f"expected {expected!r}"
        )

    # No transitive keys at all satisfies ForAllValues over an empty set.
    bare = assume(listed_arn, "no-transitive", None)
    assert bare["AssumedRoleUser"]["Arn"].endswith(f":assumed-role/{listed}/no-transitive"), (
        f"no-transitive session ARN ends {bare['AssumedRoleUser']['Arn'].rsplit(':', 1)[-1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
