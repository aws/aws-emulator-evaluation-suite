"""delete-webauthn-credential-id-over-length-limit-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-webauthn-credential-id-over-length-limit-rejected"
GROUP = "validation"
SERVICES = ["cognito-idp"]

_MAX_ID = 131072


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """DeleteWebAuthnCredential validates CredentialId's 131072-character maximum: one character more is
    InvalidParameterException, while an id at the limit is looked up and reported as no such credential.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_DeleteWebAuthnCredential.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-passkey-len-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": "webauthn-credential-id-length"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="passkey-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("sim2real-passkey-user-")
    password = "Passkey-Length-4q!"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)
    access_token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]

    at_limit = "Q" * _MAX_ID
    got = _refusal(lambda: idp.delete_web_authn_credential(AccessToken=access_token, CredentialId=at_limit))
    assert got == ("ResourceNotFoundException", "The credential does not exist"), (
        f"a {_MAX_ID}-character CredentialId the user never registered answered {got!r}"
    )

    over = "Q" * (_MAX_ID + 1)
    got = _refusal(lambda: idp.delete_web_authn_credential(AccessToken=access_token, CredentialId=over))
    expected = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{over}' at 'credentialId' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_ID}",
    )
    assert got == expected, (
        f"a {_MAX_ID + 1}-character CredentialId answered {got[0]!r} with a {len(got[1])}-character "
        f"message starting {got[1][:120]!r}, expected {expected[0]!r} naming the {_MAX_ID} maximum"
    )

    listed = idp.list_web_authn_credentials(AccessToken=access_token)["Credentials"]
    assert listed == [], f"the user lists passkeys it never registered: {listed!r}"
    who = idp.get_user(AccessToken=access_token)["Username"]
    assert who == username, f"the access token stopped naming its user after the refusal: {who!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
