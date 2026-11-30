"""session-tag-decides-which-secret-an-assumed-role-reads-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-tag-decides-which-secret-an-assumed-role-reads-denied"
GROUP = "abac"
SERVICES = ["iam", "secretsmanager", "sts"]

_KEY = "cost-center"
# New role trust and new session keys take a few seconds to be honoured everywhere.
_WARMUP_ATTEMPTS = 10
_WARMUP_CODES = frozenset(
    {"AccessDenied", "AccessDeniedException", "InvalidClientTokenId", "UnrecognizedClientException"}
)


def _gone(fn, *codes):
    """Run a delete; only the resource's own not-found codes mean it is already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _fresh_session(ctx, sts, role_arn, session, center):
    """A secretsmanager client for ``session`` of the role, carrying the ``center`` session tag."""
    for attempt in range(_WARMUP_ATTEMPTS):
        try:
            got = sts.assume_role(
                RoleArn=role_arn,
                RoleSessionName=session,
                Tags=[{"Key": _KEY, "Value": center}],
                DurationSeconds=900,
            )["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == _WARMUP_ATTEMPTS - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    return ctx.client(
        "secretsmanager",
        creds={
            "aws_access_key_id": got["AccessKeyId"],
            "aws_secret_access_key": got["SecretAccessKey"],
            "aws_session_token": got["SessionToken"],
        },
    )


def _read_once_ready(sm, secret_arn):
    """The secret string the session reads, waiting out credential and policy propagation."""
    for attempt in range(_WARMUP_ATTEMPTS):
        try:
            return sm.get_secret_value(SecretId=secret_arn)["SecretString"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _WARMUP_CODES or attempt == _WARMUP_ATTEMPTS - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _refusal(fn):
    """``(code, message)`` of the refused call; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the read was expected to be refused but returned {sorted(out)!r}")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """One role whose policy compares the secret's tag with ${aws:PrincipalTag}: each session reads
    only the secret tagged like its own session tag and is denied the other, so the session tag,
    not the role, decides access.
    """
    iam, sts, sm = ctx.client("iam"), ctx.client("sts"), ctx.client("secretsmanager")
    account = ctx.account
    east, west = ctx.unique_name("east-"), ctx.unique_name("west-")

    role = ctx.unique_name("sim2real-xsvc-abac-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "secretsmanager:GetSecretValue",
            "Resource": "*",
            "Condition": {"StringEquals": {
                f"secretsmanager:ResourceTag/{_KEY}": f"${{aws:PrincipalTag/{_KEY}}}"
            }},
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-own-center", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-own-center"), "NoSuchEntity"
    ))

    arns = {}
    for center, value in ((east, "east-ledger"), (west, "west-ledger")):
        arn = sm.create_secret(
            Name=ctx.unique_name("sim2real-xsvc-abac-"),
            SecretString=value,
            Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": _KEY, "Value": center}],
        )["ARN"]
        ctx.on_cleanup(_gone(
            lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        ))
        arns[center] = arn

    as_east = _fresh_session(ctx, sts, role_arn, "east-reader", east)
    as_west = _fresh_session(ctx, sts, role_arn, "west-reader", west)

    got_east = _read_once_ready(as_east, arns[east])
    assert got_east == "east-ledger", f"the east session read {got_east!r} from its own secret"
    got_west = _read_once_ready(as_west, arns[west])
    assert got_west == "west-ledger", f"the west session read {got_west!r} from its own secret"

    for reader, session, other in ((as_east, "east-reader", west), (as_west, "west-reader", east)):
        code, message = _refusal(lambda c=reader, o=other: c.get_secret_value(SecretId=arns[o]))
        expected = (
            f"User: arn:aws:sts::{account}:assumed-role/{role}/{session} is not authorized to "
            f"perform: secretsmanager:GetSecretValue on resource: {arns[other]} because no "
            "identity-based policy allows the secretsmanager:GetSecretValue action"
        )
        assert (code, message) == ("AccessDeniedException", expected), (
            f"{session} reading the secret tagged {other!r} gave {(code, message)!r}"
        )

    # The refusals changed nothing: each secret still holds its value and its tag.
    for center, value in ((east, "east-ledger"), (west, "west-ledger")):
        held = sm.get_secret_value(SecretId=arns[center])["SecretString"]
        assert held == value, f"the {center!r} secret now holds {held!r}"
        tags_now = {t["Key"]: t["Value"] for t in sm.describe_secret(SecretId=arns[center])["Tags"]}
        assert tags_now.get(_KEY) == center, f"the {center!r} secret's tags became {tags_now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
