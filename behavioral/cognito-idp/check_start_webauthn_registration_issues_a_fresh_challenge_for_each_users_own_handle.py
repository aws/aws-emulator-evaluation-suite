"""start-webauthn-registration-issues-a-fresh-challenge-for-each-users-own-handle."""
from __future__ import annotations

import base64
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-webauthn-registration-issues-a-fresh-challenge-for-each-users-own-handle"
GROUP = "passkeys"
SERVICES = ["cognito-idp"]

_KEEP = {"sim2real": CHECK}
_RELYING_PARTY = "example.com"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _unb64(text: str) -> bytes:
    """Bytes of a base64url value, padding restored."""
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartWebAuthnRegistration returns creation options for the pool's relying party whose
    user.id encodes the caller's own sub and name is the caller's username, with a new challenge on
    every call; starting registration stores no credential.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_StartWebAuthnRegistration.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-authentication-flow-methods.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pkopts-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]}},
        UserPoolTags=_KEEP,
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    assert len(pool_id) <= 55 and re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"CreateUserPool returned pool id {pool_id!r}"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="passkey-options-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_USER_AUTH",
                           "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[0-9a-z]{1,128}", client_id), (
        f"CreateUserPoolClient returned client id {client_id!r}"
    )
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="OFF",
        WebAuthnConfiguration={"RelyingPartyId": _RELYING_PARTY, "UserVerification": "preferred"},
    )

    def enrol(name: str, secret: str) -> tuple[str, str]:
        """The user's sub and an access token from a password sign-in."""
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=secret,
                                    Permanent=True)
        attrs = idp.admin_get_user(UserPoolId=pool_id, Username=name)["UserAttributes"]
        sub = next(a["Value"] for a in attrs if a["Name"] == "sub")
        uuid = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        assert re.fullmatch(uuid, sub), (
            f"AdminGetUser returned sub {sub!r}, not a UUID"
        )
        token = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": secret},
        )["AuthenticationResult"]["AccessToken"]
        assert re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", token), "the access token is not a JWT"
        return sub, token

    users = {"paulo.santos": "Meadow-Cobalt3!r", "akua.mansa": "Fjord-Ember6?t"}
    seen_challenges: list[bytes] = []
    handles: dict[str, bytes] = {}
    for name, secret in users.items():
        sub, token = enrol(name, secret)
        for _ in range(2):
            options = idp.start_web_authn_registration(AccessToken=token)[
                "CredentialCreationOptions"]
            rp_id = options["rp"]["id"]
            assert rp_id == _RELYING_PARTY, f"the options name relying party {rp_id!r}"
            user = options["user"]
            assert user["name"] == name, f"the options name user {user['name']!r}, not {name!r}"
            handle = _unb64(user["id"])
            assert handle == sub.encode(), (
                f"user.id of {name!r} decodes to {len(handle)} bytes that are not its sub"
            )
            assert handles.setdefault(name, handle) == handle, (
                f"user.id of {name!r} changed between two registration starts"
            )
            challenge = _unb64(options["challenge"])
            assert len(challenge) >= 16, f"the challenge decodes to only {len(challenge)} bytes"
            assert challenge not in seen_challenges, (
                f"registration start {len(seen_challenges) + 1} repeated an earlier challenge"
            )
            seen_challenges.append(challenge)
            excluded = options.get("excludeCredentials")
            assert excluded == [], f"a user with no passkey is told to exclude {excluded!r}"
        stored = idp.list_web_authn_credentials(AccessToken=token)["Credentials"]
        assert stored == [], f"starting registration stored {len(stored)} credential(s)"

    assert len(set(handles.values())) == len(users), "two users received the same user handle"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
