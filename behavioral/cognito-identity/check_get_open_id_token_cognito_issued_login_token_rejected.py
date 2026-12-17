"""get-open-id-token-cognito-issued-login-token-rejected."""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-open-id-token-cognito-issued-login-token-rejected"
GROUP = "basic-flow"
SERVICES = ["cognito-identity"]

_PROVIDER = "login.examplecorp.portal"


def _jwt_claims(token: str) -> dict:
    middle = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(middle + "=" * (-len(middle) % 4)))


def _id_of_form(ctx, identity_id: str) -> str:
    """``identity_id`` once it has the <region>:<uuid> form; any other form fails the check."""
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", identity_id), (
        f"an identity id of length {len(identity_id)} is not <region>:<uuid>"
    )
    return identity_id


def _refused_with(fn) -> tuple[str, str]:
    """The (code, message) of the refusal; an accepted call fails the check, naming its keys."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    accepted.pop("ResponseMetadata", None)
    raise AssertionError(f"the token request was accepted, returning keys {sorted(accepted)}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetOpenIdToken issues a guest identity a token naming it, but refuses a token the identity
    pool itself issued as a login (NotAuthorizedException); the guest gains no login and still vends.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real-cogtok-"),
        AllowUnauthenticatedIdentities=True,
        DeveloperProviderName=_PROVIDER,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]

    def _drop() -> None:
        try:
            ci.delete_identity_pool(IdentityPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop)

    guest_id = _id_of_form(ctx, ci.get_id(IdentityPoolId=pool_id)["IdentityId"])
    issued = ci.get_open_id_token(IdentityId=guest_id)
    assert issued["IdentityId"] == guest_id, "GetOpenIdToken answered for another identity"
    guest_claims = _jwt_claims(issued["Token"])
    assert guest_claims["sub"] == guest_id, "the guest token names another subject"
    assert guest_claims["aud"] == pool_id, f"the guest token has audience {guest_claims['aud']!r}"
    assert guest_claims["amr"] == ["unauthenticated"], f"guest amr is {guest_claims['amr']!r}"

    member = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={_PROVIDER: "mary.major"}
    )
    member_id = _id_of_form(ctx, member["IdentityId"])
    member_claims = _jwt_claims(member["Token"])
    assert member_claims["iss"] == guest_claims["iss"], (
        "the developer token and the guest token name different issuers"
    )
    issuer = urlparse(member_claims["iss"])
    login_key = issuer.netloc + issuer.path
    assert issuer.scheme == "https" and issuer.netloc and not (issuer.query or issuer.fragment), (
        f"the issuer claim {member_claims['iss']!r} is not an https origin"
    )

    got = _refused_with(
        lambda: ci.get_open_id_token(IdentityId=guest_id, Logins={login_key: member["Token"]})
    )
    assert got == ("NotAuthorizedException", "Invalid login token. Can't pass in a Cognito token."), (
        f"GetOpenIdToken with a pool-issued token as a login answered {got!r}"
    )

    described = ci.describe_identity(IdentityId=guest_id)
    assert not described.get("Logins"), f"the guest identity gained logins {described['Logins']!r}"
    owner = ci.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier="mary.major", MaxResults=10
    )["IdentityId"]
    assert owner == member_id, "the developer identifier moved to another identity"
    assert owner != guest_id, "the developer identifier now resolves to the guest identity"

    after = ci.get_open_id_token(IdentityId=guest_id)
    assert after["IdentityId"] == guest_id, "after the refusal the guest vends for another identity"
    assert _jwt_claims(after["Token"])["amr"] == ["unauthenticated"], (
        "after the refusal the guest token is no longer unauthenticated"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
