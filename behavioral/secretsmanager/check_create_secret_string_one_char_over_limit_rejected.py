"""create-secret-string-one-char-over-limit-rejected."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-secret-string-one-char-over-limit-rejected"
GROUP = "limits"
SERVICES = ["secretsmanager"]

CEILING = 65536
NOT_FOUND = "ResourceNotFoundException"


def _payload(size: int) -> str:
    """ASCII text of exactly ``size`` characters, one byte each."""
    block = "limit-probe-0123456789-"
    return (block * (size // len(block) + 1))[:size]


def _fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _forget_secret(sm, secret_id: str) -> None:
    """Delete the secret with no recovery window and wait until a read no longer finds it."""
    try:
        sm.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != NOT_FOUND:
            raise
    for _ in range(30):
        try:
            sm.describe_secret(SecretId=secret_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == NOT_FOUND:
                return
            raise
        time.sleep(2)
    raise AssertionError(f"secret {secret_id} was still readable 60 s after its forced delete")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _create(ctx, sm, name: str, value: str) -> dict:
    resp = sm.create_secret(
        Name=name, SecretString=value, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(lambda arn=resp["ARN"]: _forget_secret(sm, arn))
    return resp


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateSecret refuses a 65537-character SecretString with ValidationException and creates
    nothing, while 65536 characters under the same name is stored and read back intact.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_CreateSecret.html
    """
    sm = ctx.client("secretsmanager")

    # Positive control: a separate secret at exactly the ceiling is stored whole.
    at_ceiling = _payload(CEILING)
    control = _create(ctx, sm, ctx.unique_name("sim2real-behav-sslimit-ok-"), at_ceiling)
    read = sm.get_secret_value(SecretId=control["ARN"])["SecretString"]
    assert len(read) == CEILING and _fingerprint(read) == _fingerprint(at_ceiling), (
        f"the {CEILING}-character value read back as {len(read)} characters, "
        f"sha256 {_fingerprint(read)} vs {_fingerprint(at_ceiling)}"
    )

    # One character over, under a fresh name.
    name = ctx.unique_name("sim2real-behav-sslimit-over-")
    over = at_ceiling + "z"
    try:
        accepted = sm.create_secret(
            Name=name, SecretString=over, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda arn=accepted["ARN"]: _forget_secret(sm, arn))
        raise AssertionError(
            f"a {CEILING + 1}-character SecretString was accepted; version {accepted['VersionId']!r}"
        )
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'secretString' failed to satisfy constraint: "
        f"Member must have length less than or equal to {CEILING}",
    )
    assert got == expected, f"expected {expected!r}, got {got!r}"

    # The refused create left no secret behind under that name.
    missing = _refusal(lambda: sm.describe_secret(SecretId=name))
    assert missing == (NOT_FOUND, "Secrets Manager can't find the specified secret."), (
        f"DescribeSecret on the refused name answered {missing!r}"
    )

    # The same name accepts the value trimmed back to the ceiling.
    retry = _create(ctx, sm, name, over[:CEILING])
    stored = sm.get_secret_value(SecretId=name)
    assert stored["VersionId"] == retry["VersionId"], (
        f"AWSCURRENT is {stored['VersionId']!r}, expected the version the create returned "
        f"{retry['VersionId']!r}"
    )
    assert _fingerprint(stored["SecretString"]) == _fingerprint(at_ceiling), (
        f"stored {len(stored['SecretString'])} characters, sha256 "
        f"{_fingerprint(stored['SecretString'])}, expected {CEILING} characters "
        f"sha256 {_fingerprint(at_ceiling)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
