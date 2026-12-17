"""set-identity-pool-roles-role-mapping-key-length-bound-rejected."""
from __future__ import annotations

import re

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-identity-pool-roles-role-mapping-key-length-bound-rejected"
GROUP = "validation"
SERVICES = ["cognito-identity"]

_KEY_MAX = 2048
_MODEL_MAX = 128


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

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
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _unhashed(message: str) -> str:
    """The message with the per-request object hash after each '@' replaced by a fixed marker."""
    return re.sub(r"@[0-9a-f]+\}", "@<hash>}", message)


def _key(length: int) -> str:
    """A provider-shaped RoleMappings key of exactly ``length`` characters."""
    head = "example.com/"
    return head + "k" * (length - len(head))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """SetIdentityPoolRoles bounds a RoleMappings key at 2048 characters: keys of 129 and 2048 pass
    the length rule and are refused only as unconfigured providers, a 2049-character key and an empty
    key are refused by it, and the pool keeps the mapping for its own user pool app client.
    """
    idp = ctx.client("cognito-idp")
    # The SDK refuses an empty map key itself; turning its checks off lets AWS answer the request.
    cid = ctx.client("cognito-identity", config=Config(parameter_validation=False))

    user_pool_id = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-behav-up-"))["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=user_pool_id), "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=user_pool_id, ClientName=ctx.unique_name("sim2real-behav-app-"), GenerateSecret=False
    )["UserPoolClient"]["ClientId"]

    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{user_pool_id}"
    pool_id = cid.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real-behav-ip-"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{"ProviderName": provider, "ClientId": client_id, "ServerSideTokenCheck": False}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: cid.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException"))

    mapping = {"Type": "Token", "AmbiguousRoleResolution": "Deny"}
    configured = f"{provider}:{client_id}"
    cid.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={}, RoleMappings={configured: mapping})
    stored = cid.get_identity_pool_roles(IdentityPoolId=pool_id).get("RoleMappings")
    assert stored == {configured: mapping}, f"the configured provider's mapping read back as {stored!r}"

    for length in (_MODEL_MAX + 1, _KEY_MAX):
        key = _key(length)
        got = _refusal(
            lambda k=key: cid.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={}, RoleMappings={k: mapping})
        )
        expected = (
            "InvalidParameterException",
            f"({key}) is not a valid RoleMapping ProviderName or is not a configured provider.",
        )
        assert got == expected, f"a {length}-character key was refused with {got!r}"

    for key in (_key(_KEY_MAX + 1), ""):
        code, message = _refusal(
            lambda k=key: cid.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={}, RoleMappings={k: mapping})
        )
        assert code == "ValidationException", f"a {len(key)}-character key was refused with {code!r}: {message!r}"
        expected_message = (
            f"1 validation error detected: Value '{{{key}=com.amazonaws.cognito.identity.model.RoleMapping@<hash>}}' "
            "at 'roleMappings' failed to satisfy constraint: Map keys must satisfy constraint: "
            f"[Member must have length less than or equal to {_KEY_MAX}, Member must have length greater than or equal to 1]"
        )
        assert _unhashed(message) == expected_message, f"a {len(key)}-character key's refusal message was {message!r}"

    after = cid.get_identity_pool_roles(IdentityPoolId=pool_id).get("RoleMappings")
    assert after == {configured: mapping}, f"after the refusals the pool's mappings read {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
