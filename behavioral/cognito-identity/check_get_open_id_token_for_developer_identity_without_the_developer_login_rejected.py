"""get-open-id-token-for-developer-identity-without-the-developer-login-rejected."""
from __future__ import annotations

import base64
import json
import re
import uuid
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-open-id-token-for-developer-identity-without-the-developer-login-rejected"
GROUP = "developer-logins"
SERVICES = ["cognito-identity"]

_GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refused(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an answer instead fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _undo(delete, *gone_codes: str):
    """Teardown that runs ``delete`` and tolerates only the resource's own not-found codes."""

    def _go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _login_key(issuer: str) -> str:
    """The Logins key for a token: its issuer host, without the URL scheme the claim carries."""
    parsed = urlparse(issuer)
    return parsed.netloc if parsed.scheme else issuer


def _claims(token: str) -> dict:
    """The decoded claim set of a compact JWT."""
    segment = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def _identities(ci, pool_id: str) -> set[str]:
    """Every identity id the identity pool holds, across pages."""
    ids, token = set(), None
    while True:
        kwargs = {"IdentityPoolId": pool_id, "MaxResults": 60}
        if token:
            kwargs["NextToken"] = token
        page = ci.list_identities(**kwargs)
        ids.update(i["IdentityId"] for i in page.get("Identities", []))
        token = page.get("NextToken")
        if not token:
            return ids


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetOpenIdTokenForDeveloperIdentity whose Logins hold the identity's own token but no developer
    login is refused with InvalidParameterException and changes nothing; with the login it succeeds.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    provider = f"login.{ctx.unique_name('sim2real.devkey.')}"
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_devkey_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _undo(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}:{_GUID}", pool_id), (
        f"identity pool id {pool_id!r} is not '<region>:<guid>'"
    )

    user = f"account-{uuid.uuid4().hex[:10]}"
    first = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: user}
    )
    identity_id = first["IdentityId"]
    assert re.fullmatch(r"[\w-]+:[0-9a-f-]+", identity_id), f"IdentityId {identity_id!r} is malformed"
    own_token_key = _login_key(_claims(first["Token"])["iss"])

    got = _refused(
        lambda: ci.get_open_id_token_for_developer_identity(
            IdentityPoolId=pool_id, IdentityId=identity_id, Logins={own_token_key: first["Token"]}
        )
    )
    assert got == ("InvalidParameterException", "This identity pool does not support the specified developer provider."), (
        f"Logins without the developer provider answered {got!r}"
    )

    held = ci.describe_identity(IdentityId=identity_id).get("Logins", [])
    assert held == [provider], f"after the refusal the identity holds {len(held)} provider(s)"
    population = _identities(ci, pool_id)
    assert population == {identity_id}, (
        f"the refused call must mint nothing; the pool holds {len(population)} identities"
    )

    again = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, IdentityId=identity_id, Logins={provider: user}
    )
    assert again["IdentityId"] == identity_id, (
        f"the developer login resolved to {again['IdentityId']!r} instead of its identity"
    )
    claims = _claims(again["Token"])
    assert claims["sub"] == identity_id, f"the developer token's sub is {claims['sub']!r}"
    assert claims["aud"] == pool_id, f"the developer token's aud is {claims['aud']!r}"
    issuer = urlparse(claims["iss"])
    assert issuer.scheme == "https" and issuer.hostname.split(".")[0] == "cognito-identity", (
        f"the developer token's iss is {claims['iss']!r}, not the identity service's https issuer"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
