"""iam-user-access-key-wrong-secret-and-inactive-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iam-user-access-key-wrong-secret-and-inactive-key-rejected"
GROUP = "auth"
SERVICES = ["cloudhsmv2", "iam"]

# an access key set Inactive keeps signing accepted requests for minutes while the change spreads
_DEACTIVATION_WAIT_S = 600.0


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or reports one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until_accepted(ctx, fn, *pending_codes: str):
    """``fn()`` once a new key or permission is visible: retries only ``pending_codes``."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            left = ctx.time_left()
            if exc.response["Error"]["Code"] not in pending_codes or attempt == 9:
                raise
            if left is not None and left < 60:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _refusal_once_key_known(ctx, fn) -> tuple[str, str]:
    """The refusal of ``fn`` once every endpoint knows a new key id.

    A key id not yet visible everywhere answers UnrecognizedClientException; only that is retried.
    """
    delay = 1.0
    for attempt in range(10):
        code, msg = _refusal(fn)
        left = ctx.time_left()
        if code != "UnrecognizedClientException" or attempt == 9 or (left is not None and left < 60):
            return code, msg
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _refused_eventually(ctx, fn) -> tuple[str, str]:
    """Code and message of the first refusal of ``fn``, polled while a key change propagates."""
    deadline = time.monotonic() + _DEACTIVATION_WAIT_S
    delay = 2.0
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        left = ctx.time_left()
        if time.monotonic() > deadline or (left is not None and left < 30):
            raise AssertionError("a deactivated access key still signed accepted requests")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An IAM user's active access key signs CloudHSM API calls; the same key id with a wrong
    secret is refused as a signature mismatch, and the key once set Inactive is refused.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-xsvc-hsmkey-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "cloudhsm:DescribeClusters", "Resource": "*"}],
    }
    iam.put_user_policy(UserName=user, PolicyName="describe-clusters", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="describe-clusters"),
        "NoSuchEntity",
    ))
    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=user, AccessKeyId=key_id), "NoSuchEntity"
    ))
    assert key_id.startswith("AKIA"), f"access key id has prefix {key_id[:4]!r}, expected 'AKIA'"
    secret = key.get("SecretAccessKey")
    assert isinstance(secret, str) and len(secret) == 40, (
        f"CreateAccessKey returned a secret of length {len(secret or '')}, expected 40"
    )

    signed = ctx.client("cloudhsmv2", creds={
        "aws_access_key_id": key_id, "aws_secret_access_key": secret,
    })
    listed = _until_accepted(
        ctx, lambda: signed.describe_clusters(),
        "UnrecognizedClientException", "AccessDeniedException",
    )
    assert isinstance(listed.get("Clusters"), list), (
        f"DescribeClusters signed by the user's key returned no Clusters list: {sorted(listed)!r}"
    )

    wrong = secret[:-1] + ("A" if secret[-1] != "A" else "B")
    mismatched = ctx.client("cloudhsmv2", creds={
        "aws_access_key_id": key_id, "aws_secret_access_key": wrong,
    })
    code, msg = _refusal_once_key_known(ctx, lambda: mismatched.describe_clusters())
    assert code == "InvalidSignatureException", (
        f"the key id with a wrong secret gave {code!r}, expected InvalidSignatureException"
    )
    assert msg == (
        "The request signature we calculated does not match the signature you provided. "
        "Check your AWS Secret Access Key and signing method. "
        "Consult the service documentation for details."
    ), f"the key id with a wrong secret gave message {msg!r}"

    iam.update_access_key(UserName=user, AccessKeyId=key_id, Status="Inactive")
    code, msg = _refused_eventually(ctx, lambda: signed.describe_clusters())
    assert code == "UnrecognizedClientException", (
        f"the deactivated key gave {code!r}, expected UnrecognizedClientException"
    )
    assert msg == "The security token included in the request is invalid.", (
        f"the deactivated key gave message {msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
