"""scoped-session-description-length-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-session-description-length-bounds-rejected"
GROUP = "limits"
SERVICES = ["sts"]

_ROLE_POLICY = "scope-down-only"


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


def _fresh(call):
    """``call()`` with freshly issued credentials, retried on a bounded InvalidClientTokenId."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidClientTokenId" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetScopedCredentials takes a ScopedSessionDescription of 2 to 256 characters: both bounds
    issue credentials that act as the same session, and 1 or 257 characters is a ValidationError
    naming the bound broken.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-scoped-len-")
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
        PolicyName=_ROLE_POLICY,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"}],
        }),
    )
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_ROLE_POLICY), "NoSuchEntity"
    ))

    session = "length-bounds"
    creds = _assume(sts, role_arn, session)
    # botocore checks the minimum length itself; switch that off so the request reaches STS.
    as_role = ctx.client(
        "sts",
        config=Config(parameter_validation=False),
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )
    session_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session}"

    for accepted in ("ok", "d" * 256):
        issued = _fresh(lambda a=accepted: as_role.get_scoped_credentials(
            DurationSeconds=900, ScopedSessionDescription=a
        ))
        arn = issued["SessionInfo"]["Arn"]
        assert arn == session_arn, (
            f"a {len(accepted)}-character description issued a session {arn!r}"
        )
        scoped = issued["Credentials"]
        spender = ctx.client("sts", creds={
            "aws_access_key_id": scoped["AccessKeyId"],
            "aws_secret_access_key": scoped["SecretAccessKey"],
            "aws_session_token": scoped["SessionToken"],
        })
        who = _fresh(spender.get_caller_identity)["Arn"]
        assert who == session_arn, (
            f"credentials issued for a {len(accepted)}-character description act as {who!r}"
        )

    refused = (
        ("d", "Member must have length greater than or equal to 2"),
        ("d" * 257, "Member must have length less than or equal to 256"),
    )
    for bad, bound in refused:
        got = _refusal(lambda b=bad: as_role.get_scoped_credentials(
            DurationSeconds=900, ScopedSessionDescription=b
        ))
        expected = (
            "ValidationError",
            f"1 validation error detected: Value '{bad}' at 'scopedSessionDescription' failed "
            f"to satisfy constraint: {bound}",
        )
        assert got == expected, (
            f"a {len(bad)}-character description answered {got!r}, expected {expected!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
