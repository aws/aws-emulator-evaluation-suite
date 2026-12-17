"""get-open-id-token-keyed-by-the-developer-provider-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-open-id-token-keyed-by-the-developer-provider-rejected"
GROUP = "public-api-logins"
SERVICES = ["cognito-identity"]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an unexpected success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but answered {sorted(answer)!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _jwt_shaped(token: str) -> bool:
    parts = token.split(".")
    return len(parts) == 3 and all(parts)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """The unsigned GetOpenIdToken refuses a Logins entry keyed by the pool's developer provider and
    links nothing; only the signed developer call attaches that user to the same guest identity.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/developer-authenticated-identities.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    provider = f"login.sim2real.{uuid.uuid4().hex[:12]}"
    user = f"member-{uuid.uuid4().hex[:16]}"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real-ci-devkey-"),
        AllowUnauthenticatedIdentities=True,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    guest = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
    assert guest.startswith(f"{ctx.region}:"), f"GetId returned an id of shape {guest[:12]!r}..."

    # Positive control: the same identity is served a guest token when no login is sent.
    plain = ci.get_open_id_token(IdentityId=guest)
    assert plain["IdentityId"] == guest, "a guest token was issued for a different identity"
    assert _jwt_shaped(plain["Token"]), "the guest token is not a three-part JWT"

    got = _refusal(lambda: ci.get_open_id_token(IdentityId=guest, Logins={provider: user}))
    assert got == ("InvalidParameterException", "Please provide a valid public provider"), (
        f"GetOpenIdToken keyed by the developer provider answered {got!r}"
    )

    described = ci.describe_identity(IdentityId=guest)
    assert described.get("Logins", []) == [], (
        f"the refused call must link nothing, the identity lists {described.get('Logins')!r}"
    )
    missing = _refusal(lambda: ci.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier=user, MaxResults=10))
    assert missing == ("NotAuthorizedException", "You do not have access to this identity"), (
        f"the developer user must stay unregistered after the refusal, lookup answered {missing!r}"
    )

    # The signed developer operation is the documented way to attach that user to the identity.
    linked = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, IdentityId=guest, Logins={provider: user})
    assert linked["IdentityId"] == guest, "the developer login was attached to a different identity"
    assert _jwt_shaped(linked["Token"]), "the developer token is not a three-part JWT"

    after = ci.describe_identity(IdentityId=guest)
    assert after.get("Logins", []) == [provider], (
        f"the identity should list only {provider!r}, it lists {after.get('Logins')!r}"
    )
    found = ci.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier=user, MaxResults=10)
    assert found["IdentityId"] == guest, "the developer user resolves to a different identity"
    assert found.get("DeveloperUserIdentifierList") == [user], (
        f"lookup listed {found.get('DeveloperUserIdentifierList')!r}, expected only {user!r}"
    )

    # Now authenticated, the identity no longer receives a token without a login.
    forbidden = _refusal(lambda: ci.get_open_id_token(IdentityId=guest))
    assert forbidden == ("NotAuthorizedException", f"Access to Identity '{guest}' is forbidden."), (
        f"a login-free GetOpenIdToken on the now-authenticated identity answered {forbidden!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
