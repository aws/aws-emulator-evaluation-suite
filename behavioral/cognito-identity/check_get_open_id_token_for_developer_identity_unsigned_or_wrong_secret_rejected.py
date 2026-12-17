"""get-open-id-token-for-developer-identity-unsigned-or-wrong-secret-rejected."""
from __future__ import annotations

import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-open-id-token-for-developer-identity-unsigned-or-wrong-secret-rejected"
GROUP = "auth"
SERVICES = ["cognito-identity"]

UNSIGNED_CODE = "MissingAuthenticationTokenException"
UNSIGNED_MESSAGE = "Missing Authentication Token"
BAD_SECRET_CODE = "InvalidSignatureException"
BAD_SECRET_MESSAGE = (
    "The request signature we calculated does not match the signature you provided. "
    "Check your AWS Secret Access Key and signing method. "
    "Consult the service documentation for details."
)
UNKNOWN_USER_CODE = "NotAuthorizedException"
UNKNOWN_USER_MESSAGE = "You do not have access to this identity"


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but succeeded with a {type(answer).__name__}")


def _identity_ids(ci, pool_id):
    """Every IdentityId the pool holds, across pages."""
    ids, token = [], None
    while True:
        kw = {"IdentityPoolId": pool_id, "MaxResults": 60}
        if token:
            kw["NextToken"] = token
        page = ci.list_identities(**kw)
        ids += [i["IdentityId"] for i in page.get("Identities", [])]
        token = page.get("NextToken")
        if not token:
            return ids


def _listed(ci, pool_id, wanted):
    """The pool's identity ids once they include every id in ``wanted``, polled for 30 s."""
    deadline = time.monotonic() + 30
    while True:
        ids = _identity_ids(ci, pool_id)
        if set(wanted) <= set(ids) or time.monotonic() > deadline:
            return ids
        time.sleep(1)


def _registered(ci, pool_id, user):
    """The identity LookupDeveloperIdentity maps developer user ``user`` to."""
    return ci.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier=user, MaxResults=10
    ).get("IdentityId")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A developer token is issued only on a request signed with valid AWS credentials: unsigned
    or wrong-secret requests are refused and register nothing, while the signed request does.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    signed = ctx.client("cognito-identity")
    provider = "login.sim2real.example"
    pool_id = signed.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_devsig_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": GROUP},
    )["IdentityPoolId"]
    ctx.on_cleanup(lambda: signed.delete_identity_pool(IdentityPoolId=pool_id))

    first_user = ctx.unique_name("first-user-")
    second_user = ctx.unique_name("second-user-")

    def ask(client, user):
        return lambda: client.get_open_id_token_for_developer_identity(
            IdentityPoolId=pool_id, Logins={provider: user}, TokenDuration=900
        )

    granted = ask(signed, first_user)()
    first_id = granted["IdentityId"]
    assert first_id.startswith(f"{ctx.region}:") and granted.get("Token"), (
        f"the signed request returned IdentityId of shape {first_id[:12]!r}... and a token "
        f"present={bool(granted.get('Token'))}"
    )

    unsigned = ctx.client(
        "cognito-identity", config=Config(signature_version=UNSIGNED, retries={"max_attempts": 1})
    )
    got = _refusal(ask(unsigned, second_user))
    assert got == (UNSIGNED_CODE, UNSIGNED_MESSAGE), f"an unsigned request answered {got!r}"

    env = ctx.subprocess_env()
    wrong = {
        "aws_access_key_id": env["AWS_ACCESS_KEY_ID"],
        "aws_secret_access_key": "0" * 40,
    }
    if env.get("AWS_SESSION_TOKEN"):
        wrong["aws_session_token"] = env["AWS_SESSION_TOKEN"]
    forged = ctx.client(
        "cognito-identity", config=Config(retries={"max_attempts": 1}), creds=wrong
    )
    got = _refusal(ask(forged, second_user))
    assert got == (BAD_SECRET_CODE, BAD_SECRET_MESSAGE), f"a wrong-secret request answered {got!r}"

    held = _listed(signed, pool_id, [first_id])
    assert held == [first_id], (
        f"after two refused requests the pool holds {len(held)} identities, expected only the "
        f"signed request's one (match={held == [first_id]})"
    )
    got = _refusal(lambda: _registered(signed, pool_id, second_user))
    assert got == (UNKNOWN_USER_CODE, UNKNOWN_USER_MESSAGE), (
        f"looking up the developer user only refused requests named answered {got!r}"
    )
    assert _registered(signed, pool_id, first_user) == first_id, (
        "the signed request's developer user identifier does not map to its identity"
    )

    restored = ask(signed, second_user)()
    second_id = restored["IdentityId"]
    assert second_id != first_id and restored.get("Token"), (
        f"the signed request for the second user returned the first identity={second_id == first_id} "
        f"token present={bool(restored.get('Token'))}"
    )
    assert _registered(signed, pool_id, second_user) == second_id, (
        "once signed, the second developer user identifier does not map to its new identity"
    )
    assert sorted(_listed(signed, pool_id, [first_id, second_id])) == sorted([first_id, second_id]), (
        "the pool does not hold exactly the two signed requests' identities"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
