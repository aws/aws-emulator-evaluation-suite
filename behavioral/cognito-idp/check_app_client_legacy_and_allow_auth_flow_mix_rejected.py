"""app-client-legacy-and-allow-auth-flow-mix-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "app-client-legacy-and-allow-auth-flow-mix-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

_MIX_MESSAGE = "Auth flow name with prefix 'ALLOW' cannot be used with legacy auth flow names."
_LEGACY_FLOWS = ("USER_PASSWORD_AUTH", "ADMIN_NO_SRP_AUTH", "CUSTOM_AUTH_FLOW_ONLY")
_ALLOWED_FLOWS = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


def _refusal(fn) -> tuple:
    """``(code, message, http_status)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err.get("Code"), err.get("Message"), status
    raise AssertionError(f"expected a refusal, but the call succeeded: keys {sorted(result)!r}")


def _client_names(idp, pool_id: str) -> list:
    names = []
    for page in idp.get_paginator("list_user_pool_clients").paginate(
        UserPoolId=pool_id, PaginationConfig={"PageSize": 60}
    ):
        names.extend(c["ClientName"] for c in page["UserPoolClients"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An app client refuses a flow list mixing a legacy name with ALLOW_ names, on create and on
    update, with a 400 InvalidParameterException; no client is created and an update keeps the flows.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_CreateUserPoolClient.html
    """
    idp = ctx.client("cognito-idp")
    pool_name = ctx.unique_name("sim2real-flowmix-")
    pool_id = idp.create_user_pool(PoolName=pool_name, UserPoolTags={"sim2real": CHECK})["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _delete_pool(idp, pid))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"user pool id {pool_id!r} is not <region>_<suffix>"
    )

    refused_names = []
    for legacy in _LEGACY_FLOWS:
        name = f"mix-{legacy.lower()}"
        refused_names.append(name)
        got = _refusal(lambda n=name, lf=legacy: idp.create_user_pool_client(
            UserPoolId=pool_id, ClientName=n, ExplicitAuthFlows=[lf, "ALLOW_REFRESH_TOKEN_AUTH"]
        ))
        assert got == ("InvalidParameterException", _MIX_MESSAGE, 400), (
            f"create with [{legacy}, ALLOW_REFRESH_TOKEN_AUTH] gave {got!r}"
        )

    created = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="allow-only", ExplicitAuthFlows=_ALLOWED_FLOWS
    )["UserPoolClient"]
    client_id = created["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), f"client id {client_id!r} is not a ClientIdType"
    assert sorted(created["ExplicitAuthFlows"]) == sorted(_ALLOWED_FLOWS), (
        f"created client flows {created['ExplicitAuthFlows']!r}, expected {_ALLOWED_FLOWS!r}"
    )

    names = _client_names(idp, pool_id)
    assert sorted(names) == ["allow-only"], (
        f"pool lists clients {sorted(names)!r}; refused creates {refused_names!r} must leave none"
    )

    for legacy in _LEGACY_FLOWS:
        got = _refusal(lambda lf=legacy: idp.update_user_pool_client(
            UserPoolId=pool_id, ClientId=client_id, ClientName="allow-only",
            ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", lf, "ALLOW_REFRESH_TOKEN_AUTH"],
        ))
        assert got == ("InvalidParameterException", _MIX_MESSAGE, 400), (
            f"update adding {legacy} to the ALLOW_ flows gave {got!r}"
        )

    kept = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]
    assert sorted(kept["ExplicitAuthFlows"]) == sorted(_ALLOWED_FLOWS), (
        f"after refused updates the client has flows {kept['ExplicitAuthFlows']!r}, "
        f"expected the previous {_ALLOWED_FLOWS!r}"
    )

    changed = idp.update_user_pool_client(
        UserPoolId=pool_id, ClientId=client_id, ClientName="allow-only",
        ExplicitAuthFlows=["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]
    assert sorted(changed["ExplicitAuthFlows"]) == ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_SRP_AUTH"], (
        f"an all-ALLOW_ update gave flows {changed['ExplicitAuthFlows']!r}"
    )
    read = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]
    assert sorted(read["ExplicitAuthFlows"]) == ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_SRP_AUTH"], (
        f"describe after the accepted update shows flows {read['ExplicitAuthFlows']!r}"
    )


def _delete_pool(idp, pool_id: str) -> None:
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
