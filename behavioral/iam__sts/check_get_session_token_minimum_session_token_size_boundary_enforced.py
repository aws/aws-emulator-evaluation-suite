"""get-session-token-minimum-session-token-size-boundary-enforced."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-session-token-minimum-session-token-size-boundary-enforced"
GROUP = "credential-issuance"
SERVICES = ["iam", "sts"]


def _new_access_key(ctx):
    """A fresh IAM user's long-term access key, usable once the new key has propagated."""
    iam = ctx.client("iam")
    user_name = ctx.unique_name("sim2real-behav-mintoksize-")
    iam.create_user(UserName=user_name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: iam.delete_user(UserName=user_name))
    access_key = iam.create_access_key(UserName=user_name)["AccessKey"]
    key_id = access_key["AccessKeyId"]
    ctx.on_cleanup(lambda: iam.delete_access_key(UserName=user_name, AccessKeyId=key_id))
    creds = {
        "aws_access_key_id": key_id,
        "aws_secret_access_key": access_key["SecretAccessKey"],
    }
    probe = ctx.client("sts", creds=creds)
    deadline = time.monotonic() + 60.0
    last_code = None
    while time.monotonic() < deadline:
        try:
            probe.get_caller_identity()
            return creds
        except ClientError as exc:
            last_code = exc.response.get("Error", {}).get("Code")
            time.sleep(2.0)
    raise AssertionError(f"new access key never propagated to STS; last code {last_code!r}")


def _refusal(fn):
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetSessionToken pads the session token up to a requested MinimumSessionTokenSize of
    4096 bytes (SessionTokenUtilization reaching exactly 100), and refuses 4097 with the
    documented range error.

    Reference: https://docs.aws.amazon.com/sdk-for-kotlin/api/latest/sts/aws.sdk.kotlin.services.sts.model/-assume-role-request/minimum-session-token-size.html
    """
    user_creds = _new_access_key(ctx)
    # botocore's own client-side range check would otherwise raise ParamValidationError
    # locally for the over-max probe below, masking the service's own answer.
    client = ctx.client(
        "sts", creds=user_creds, config=Config(parameter_validation=False, retries={"max_attempts": 1})
    )

    unpadded = client.get_session_token(DurationSeconds=900)
    assert unpadded["SessionTokenSize"] < 4096, (
        f"a token issued without MinimumSessionTokenSize must stay below the 4096-byte maximum, "
        f"got SessionTokenSize={unpadded['SessionTokenSize']!r}"
    )

    padded = client.get_session_token(DurationSeconds=900, MinimumSessionTokenSize=4096)
    assert padded["SessionTokenSize"] == 4096, (
        f"requesting MinimumSessionTokenSize=4096 must pad the token to exactly 4096 bytes, "
        f"got SessionTokenSize={padded['SessionTokenSize']!r}"
    )
    assert padded["SessionTokenUtilization"] == 100, (
        f"a token padded to the 4096-byte maximum must report SessionTokenUtilization=100, "
        f"got {padded['SessionTokenUtilization']!r}"
    )

    code, message = _refusal(
        lambda: client.get_session_token(DurationSeconds=900, MinimumSessionTokenSize=4097)
    )
    assert code == "ValidationError", f"expected ValidationError for MinimumSessionTokenSize=4097, got {code}"
    assert message == (
        "1 validation error detected: Value '4097' at 'minimumSessionTokenSize' failed to "
        "satisfy constraint: Member must have value less than or equal to 4096"
    ), message


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
