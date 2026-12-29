"""assume-role-session-tag-keys-differing-only-in-case-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-session-tag-keys-differing-only-in-case-rejected"
GROUP = "session-tags"
SERVICES = ["sts"]

_LABEL = [{"Key": "sim2real", "Value": "case-folded-session-tag-keys"}]
_CASE_CLASH = "Duplicate tag keys found. Please note that Tag keys are case insensitive."
# A role IAM has just written, or keys STS has just minted, answer these until they propagate.
_NOT_YET = ("AccessDenied", "InvalidClientTokenId")


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; anything but the resource's own not-found code raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _once_propagated(call, what: str):
    """``call()``, retried with backoff while a new role is still unknown to STS (10 tries)."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET or attempt == 9:
                raise
        # Nothing reports a role becoming assumable, so back off and ask again.
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what}: still not propagated")


def _refusal_of(call) -> tuple[str, str]:
    """(code, message) ``call()`` is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(
        f"AssumeRole accepted the request and returned {sorted(answer)!r}; a refusal was expected"
    )


def _settled_refusal(call) -> tuple[str, str]:
    """``_refusal_of(call)``, asked again with backoff while the refusal is still propagation."""
    pause = 1.0
    got = _refusal_of(call)
    for _ in range(9):
        if got[0] not in _NOT_YET:
            return got
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
        got = _refusal_of(call)
    return got


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssumeRole refuses session tags Department and department together, since tag keys are case
    insensitive, while distinct keys are accepted and usable and the lower-case key alone is
    accepted under the session name requested.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    role = ctx.unique_name("sim2real-stcase-")
    created = iam.create_role(
        RoleName=role,
        Tags=_LABEL,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": ["sts:AssumeRole", "sts:TagSession"],
            }],
        }),
    )["Role"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    role_arn = created["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape for the new role: {role_arn!r}"
    )
    partition = role_arn.split(":")[1]

    # Positive control: two keys that differ in more than case are both taken.
    distinct = _once_propagated(
        lambda: sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="distinct-keys",
            Tags=[{"Key": "Department", "Value": "Marketing"}, {"Key": "Division", "Value": "Retail"}],
        ),
        "the role never became assumable with session tags",
    )
    session_arn = distinct["AssumedRoleUser"]["Arn"]
    expected_session = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/distinct-keys"
    assert session_arn == expected_session, (
        f"the tagged session ARN is {session_arn!r}, expected the role's distinct-keys session"
    )
    creds = distinct["Credentials"]
    as_session = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    who = _once_propagated(as_session.get_caller_identity, "the tagged session's keys")["Arn"]
    assert who == expected_session, (
        f"the tagged session's credentials resolve to {who!r}, not to the session AssumeRole named"
    )

    # The one break: the second key repeats the first in other letter case.
    got = _settled_refusal(lambda: sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName="case-only-keys",
        Tags=[
            {"Key": "Department", "Value": "Marketing"},
            {"Key": "department", "Value": "Engineering"},
        ],
    ))
    assert got == ("InvalidParameterValue", _CASE_CLASH), (
        f"session tags Department and department together gave {got!r}"
    )

    # The lower-case spelling on its own is a legal neighbour and is accepted after the refusal.
    lower = _once_propagated(
        lambda: sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="lower-key-only",
            Tags=[{"Key": "department", "Value": "Engineering"}],
        ),
        "the single lower-case tag request",
    )
    lower_arn = lower["AssumedRoleUser"]["Arn"]
    assert lower_arn == f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/lower-key-only", (
        f"the single lower-case tag session has ARN suffix {lower_arn.rsplit(':', 1)[-1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
