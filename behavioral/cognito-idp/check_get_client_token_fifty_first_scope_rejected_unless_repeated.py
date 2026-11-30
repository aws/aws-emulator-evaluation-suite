"""get-client-token-fifty-first-scope-rejected-unless-repeated."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-client-token-fifty-first-scope-rejected-unless-repeated"
GROUP = "m2m"
SERVICES = ["cognito-idp"]

_MAX_SCOPES = 50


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
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {sorted(result)!r}")


def _granted(result: dict) -> list[str]:
    """The scope claim of the issued access token, split into its scopes."""
    body = result["ClientAuthenticationResult"]["AccessToken"].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    return sorted(claims["scope"].split())


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetClientToken grants a client all 50 of its scopes, by name, by an empty list or with one
    repeated as a 51st entry; a 51st scope the client was not allowed is refused without a token.
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-tokenscopes-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    server = ctx.unique_name("sim2real-ledger-")
    idp.create_resource_server(
        UserPoolId=pool_id,
        Identifier=server,
        Name="ledger",
        Scopes=[
            {"ScopeName": f"op{n:02d}", "ScopeDescription": f"operation {n}"}
            for n in range(1, _MAX_SCOPES + 2)
        ],
    )
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_resource_server(UserPoolId=pool_id, Identifier=server),
            "ResourceNotFoundException",
        )
    )
    allowed = [f"{server}/op{n:02d}" for n in range(1, _MAX_SCOPES + 1)]
    withheld = f"{server}/op{_MAX_SCOPES + 1:02d}"

    client = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-machine-"),
        GenerateSecret=True,
        ExplicitAuthFlows=["ALLOW_CLIENT_TOKEN_AUTH"],
        AllowedOAuthScopes=allowed,
    )["UserPoolClient"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client["ClientId"]),
            "ResourceNotFoundException",
        )
    )

    def issue(scopes: list[str]) -> dict:
        return idp.get_client_token(
            ClientId=client["ClientId"], Secret=client["ClientSecret"], Scopes=scopes
        )

    for label, request in (
        ("all 50 by name", allowed),
        ("an empty list", []),
        ("50 plus a repeat of the first", allowed + allowed[:1]),
    ):
        granted = _granted(issue(request))
        assert granted == sorted(allowed), (
            f"requesting {label} was granted {len(granted)} scopes, missing "
            f"{sorted(set(allowed) - set(granted))!r}, extra {sorted(set(granted) - set(allowed))!r}"
        )

    got = _refusal(lambda: issue(allowed + [withheld]))
    want = ("NotAuthorizedException", "Client is not allowed to request these scopes")
    assert got == want, f"adding a scope outside the client's allowance gave {got!r}"

    read = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client["ClientId"])
    stored = sorted(read["UserPoolClient"]["AllowedOAuthScopes"])
    assert stored == sorted(allowed), (
        f"the client's allowance changed to {len(stored)} scopes; withheld present: "
        f"{withheld in stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
