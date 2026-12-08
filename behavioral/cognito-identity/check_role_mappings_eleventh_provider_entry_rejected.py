"""role-mappings-eleventh-provider-entry-rejected."""
from __future__ import annotations

import re

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-mappings-eleventh-provider-entry-rejected"
GROUP = "role-mapping-limits"
SERVICES = ["cognito-identity"]

_PROVIDERS = 11
_LIMIT = 10
_MAPPING = {"Type": "Token", "AmbiguousRoleResolution": "Deny"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _masked(message: str) -> str:
    """The message with each map entry's value masked and the entries sorted by key.

    AWS prints the refused map in no documented order, each value as an object reference.
    """
    head, sep, rest = message.partition("Value '{")
    body, sep2, tail = rest.partition("}' at ")
    if not (sep and sep2):
        return message
    keys = sorted(entry.split("=", 1)[0] for entry in body.split(", "))
    return f"{head}Value '{{{', '.join(f'{k}=<mapping>' for k in keys)}}}' at {tail}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An identity pool stores role mappings for at most ten providers: ten configured providers
    are mapped and read back, an eleventh entry is refused and the stored ten stay as they were.

    Reference: https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_SetIdentityPoolRoles.html
    """
    idp = ctx.client("cognito-idp")
    # The SDK must send the oversized map so the service's own bound answers.
    cid = ctx.client("cognito-identity", config=Config(parameter_validation=False))

    user_pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cogid-rm-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=user_pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", user_pool_id), (
        f"user pool id has an unexpected shape: {user_pool_id!r}"
    )

    client_ids = []
    for n in range(_PROVIDERS):
        client_id = idp.create_user_pool_client(
            UserPoolId=user_pool_id, ClientName=f"sim2real-rm-client-{n}", GenerateSecret=False
        )["UserPoolClient"]["ClientId"]
        assert re.fullmatch(r"[\w+]+", client_id), f"app client id has an unexpected shape: {client_id!r}"
        client_ids.append(client_id)

    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{user_pool_id}"
    pool_id = cid.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_behav_cogid_rm_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[
            {"ProviderName": provider, "ClientId": c, "ServerSideTokenCheck": False} for c in client_ids
        ],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _teardown(lambda: cid.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", pool_id), (
        f"identity pool id has an unexpected shape: {pool_id!r}"
    )

    keys = [f"{provider}:{c}" for c in client_ids]
    ten = {k: dict(_MAPPING) for k in keys[:_LIMIT]}
    eleven = {k: dict(_MAPPING) for k in keys}

    cid.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={}, RoleMappings=ten)
    stored = cid.get_identity_pool_roles(IdentityPoolId=pool_id).get("RoleMappings", {})
    assert stored == ten, f"the ten-entry mapping read back as {stored!r}, expected {ten!r}"

    code, message = _refusal(
        lambda: cid.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={}, RoleMappings=eleven)
    )
    assert code == "ValidationException", f"an eleven-entry RoleMappings was refused with {code!r}: {message!r}"
    entries = ", ".join(f"{k}=<mapping>" for k in sorted(keys))
    expected = (
        f"1 validation error detected: Value '{{{entries}}}' at 'roleMappings' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_LIMIT}"
    )
    assert _masked(message) == expected, f"refusal message was {message!r}"

    after = cid.get_identity_pool_roles(IdentityPoolId=pool_id).get("RoleMappings", {})
    assert after == ten, f"the refused update changed the stored mapping to {after!r}"
    assert keys[_LIMIT] not in after, f"the eleventh provider was mapped anyway: {sorted(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
