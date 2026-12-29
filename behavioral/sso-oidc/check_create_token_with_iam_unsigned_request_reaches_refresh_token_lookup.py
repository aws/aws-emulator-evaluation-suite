"""create-token-with-iam-unsigned-request-reaches-refresh-token-lookup."""
from __future__ import annotations

import uuid

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-token-with-iam-unsigned-request-reaches-refresh-token-lookup"
GROUP = "auth"
SERVICES = ["sso-oidc"]


def _refusal(fn) -> tuple[int, str, str]:
    """The (HTTP status, code, message) ``fn`` is refused with; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"]["Message"],
        )
    raise AssertionError(f"expected a refusal, the call returned keys {sorted(answer)!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateTokenWithIAM refresh_token request sent with no signature is judged on its grant
    first, exactly as the signed one: an unissued refresh token is InvalidGrantException and an
    absent one InvalidRequestException "Refresh token is required", never a missing-auth refusal.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateTokenWithIAM.html
    """
    signed = ctx.client("sso-oidc")
    unsigned = ctx.client("sso-oidc", config=Config(signature_version=UNSIGNED))

    suffix = uuid.uuid4().hex[:16]
    app = f"arn:aws:sso::{ctx.account}:application/ssoins-{suffix}/apl-{suffix}"
    unissued = {
        "clientId": app,
        "grantType": "refresh_token",
        "refreshToken": ctx.unique_name("sim2real-unissued-refresh-"),
    }
    absent = {"clientId": app, "grantType": "refresh_token"}

    lookup = (400, "InvalidGrantException", "Invalid refresh token provided")
    required = (400, "InvalidRequestException", "Refresh token is required")

    got = _refusal(lambda: signed.create_token_with_iam(**unissued))
    assert got == lookup, f"signed request with an unissued refresh token answered {got!r}"
    got = _refusal(lambda: unsigned.create_token_with_iam(**unissued))
    assert got == lookup, f"unsigned request with an unissued refresh token answered {got!r}"

    got = _refusal(lambda: signed.create_token_with_iam(**absent))
    assert got == required, f"signed request with no refresh token answered {got!r}"
    got = _refusal(lambda: unsigned.create_token_with_iam(**absent))
    assert got == required, f"unsigned request with no refresh token answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
