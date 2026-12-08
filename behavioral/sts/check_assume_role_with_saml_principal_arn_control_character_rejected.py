"""assume-role-with-saml-principal-arn-control-character-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'assume-role-with-saml-principal-arn-control-character-rejected'
GROUP = 'validation'
SERVICES = ['sts']

# A base64 SAML response element with no signature or attributes; never a valid assertion.
_UNSIGNED_RESPONSE = "PHNhbWxwOlJlc3BvbnNlIC8+"
_DEL = "\u007f"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A SAML provider ARN holding the DEL control character is refused as an invalid ARN,
    while the same ARN without it passes validation and is refused only because no such
    provider exists.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithSAML.html
    """
    sts = ctx.client("sts")
    role_arn = f"arn:aws:iam::{ctx.account}:role/{ctx.unique_name('sim2real-behav-saml-role-')}"
    provider_arn = (
        f"arn:aws:iam::{ctx.account}:saml-provider/{ctx.unique_name('sim2real-behav-idp-')}"
    )

    def attempt(principal_arn: str):
        return sts.assume_role_with_saml(
            RoleArn=role_arn, PrincipalArn=principal_arn, SAMLAssertion=_UNSIGNED_RESPONSE
        )

    code, message = _refusal(lambda: attempt(provider_arn + _DEL))
    assert (code, message) == ("ValidationError", "Principal ARN is invalid"), (
        f"a provider ARN ending in DEL was refused with {code!r}: {message!r}"
    )

    # Legal neighbour: the same ARN without the control character gets past validation.
    code, message = _refusal(lambda: attempt(provider_arn))
    head = (
        "Specified provider doesn't exist (Service: AWSOpenIdDiscoveryService; "
        "Status Code: 400; Error Code: AuthSamlManifestNotFoundException; Request ID: "
    )
    assert code == "InvalidIdentityToken", (
        f"a well-formed ARN of a missing provider was refused with {code!r}: {message!r}"
    )
    assert message.startswith(head) and message.endswith("; Proxy: null)"), (
        f"a well-formed ARN of a missing provider was refused with message {message!r}"
    )
    request_id = message[len(head):-len("; Proxy: null)")]
    assert _UUID.fullmatch(request_id), (
        f"the missing-provider message carries request id {request_id!r}, not a UUID"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
