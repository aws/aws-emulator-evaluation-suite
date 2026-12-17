"""scoped-session-description-outside-latin1-printables-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-session-description-outside-latin1-printables-rejected"
GROUP = "validation"
SERVICES = ["sts"]

_POLICY_NAME = "scoped-credentials-and-identity"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of a refused call; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but succeeded: {sorted(answer)!r}")


def _gone_ok(undo, *codes: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _client_for(ctx, creds: dict):
    return ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _assume(sts, role_arn: str, session: str) -> dict:
    """Assume the new role, waiting out IAM propagation with a bounded AccessDenied retry."""
    for attempt in range(10):
        try:
            return sts.assume_role(
                RoleArn=role_arn, RoleSessionName=session, DurationSeconds=3600
            )["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _scoped(as_role, description: str):
    return lambda: as_role.get_scoped_credentials(
        DurationSeconds=900, ScopedSessionDescription=description
    )


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """GetScopedCredentials accepts a ScopedSessionDescription of tab and the printable ASCII and
    Latin-1 characters, and refuses DEL, the no-break space and anything past U+00FF with a
    ValidationError; the accepted call returns credentials that act as the same role session.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-scoped-desc-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    iam.put_role_policy(
        RoleName=role,
        PolicyName=_POLICY_NAME,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["sts:GetScopedCredentials", "sts:GetCallerIdentity"],
                "Resource": "*",
            }],
        }),
    )
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY_NAME), "NoSuchEntity"
    ))

    session = "described-scope"
    as_role = _client_for(ctx, _assume(sts, role_arn, session))
    session_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session}"

    # Legal neighbour: tab, printable ASCII and the top and bottom of the Latin-1 printables.
    legal = "nightly\texport ~ caf\u00e9 \u00a1 \u00ff"
    issued = _scoped(as_role, legal)()
    arn = issued["SessionInfo"]["Arn"]
    assert arn == session_arn, f"SessionInfo.Arn was {arn!r}, expected the calling session's"
    scoped_who = _client_for(ctx, issued["Credentials"]).get_caller_identity()["Arn"]
    assert scoped_who == session_arn, f"the scoped credentials act as {scoped_who!r}"

    # Each refused value with the form STS echoes it in: a DEL comes back as U+FFFD.
    refused = (
        ("nightly\u007fexport", "nightly\ufffdexport"),
        ("nightly\u00a0export", "nightly\u00a0export"),
        ("nightly \u0100 export", "nightly \u0100 export"),
    )
    for bad, echoed in refused:
        got = _refusal(_scoped(as_role, bad))
        expected = (
            "ValidationError",
            f"1 validation error detected: Value '{echoed}' at 'scopedSessionDescription' failed "
            "to satisfy constraint: Member must satisfy regular expression pattern: "
            "[\\u0009\\u000A\\u000D\\u0020-\\u007E\\u00A1-\\u00FF]*",
        )
        assert got == expected, f"description {bad!r} answered {got!r}, expected {expected!r}"

    # The refusals did not spoil the session: the legal description is still accepted.
    again = _scoped(as_role, legal)()["SessionInfo"]["Arn"]
    assert again == session_arn, f"after the refusals the legal call returned {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
