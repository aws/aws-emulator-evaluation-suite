"""resource-server-hundred-and-first-scope-rejected."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-server-hundred-and-first-scope-rejected"
GROUP = "limits"
SERVICES = ["cognito-idp"]


def _scopes(count: int) -> list[dict]:
    return [{"ScopeName": f"res{i:03d}", "ScopeDescription": f"resource {i}"} for i in range(1, count + 1)]


def _length_refusal(scopes: list[dict]) -> tuple[str, str]:
    """The validation refusal for a scope list over 100, which echoes each scope it was sent."""
    shown = ", ".join(
        f"ResourceServerScopeType(scopeName={s['ScopeName']}, scopeDescription={s['ScopeDescription']})"
        for s in scopes
    )
    return (
        "InvalidParameterException",
        f"1 validation error detected: Value '[{shown}]' at 'scopes' failed to satisfy constraint: "
        "Member must have length less than or equal to 100",
    )


def _refused(call):
    """``(code, message)`` from the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {sorted(answer)!r}")


def _payload(jwt: str) -> dict:
    seg = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A resource server holds at most 100 custom scopes: 100 are stored and the last is grantable,
    while 101 are refused on create and on update and leave nothing changed.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    idp = ctx.client("cognito-idp")
    stem = ctx.unique_name("sim2real-rsscope")
    pool_id = idp.create_user_pool(PoolName=f"{stem}-pool", UserPoolTags={"sim2real": CHECK})[
        "UserPool"
    ]["Id"]

    def drop_pool() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop_pool)

    over_id = f"https://{stem}-over.example.com"
    got = _refused(
        lambda: idp.create_resource_server(
            UserPoolId=pool_id, Identifier=over_id, Name="over", Scopes=_scopes(101)
        )
    )
    assert got == _length_refusal(_scopes(101)), f"CreateResourceServer with 101 scopes: {got[0]!r} {got[1][-120:]!r}"
    def identifiers() -> list[str]:
        found, token = [], None
        while True:
            page = idp.list_resource_servers(
                UserPoolId=pool_id, MaxResults=50, **({"NextToken": token} if token else {})
            )
            found += [r["Identifier"] for r in page["ResourceServers"]]
            token = page.get("NextToken")
            if not token:
                return found

    assert identifiers() == [], f"the refused create left resource servers {identifiers()!r}"

    full_id = f"https://{stem}-full.example.com"
    idp.create_resource_server(UserPoolId=pool_id, Identifier=full_id, Name="full", Scopes=_scopes(100))
    stored = idp.describe_resource_server(UserPoolId=pool_id, Identifier=full_id)["ResourceServer"]
    names = sorted(s["ScopeName"] for s in stored["Scopes"])
    assert names == [f"res{i:03d}" for i in range(1, 101)], (
        f"a resource server created with 100 scopes stores {len(names)}: first {names[:2]!r}, "
        f"last {names[-2:]!r}"
    )

    got = _refused(
        lambda: idp.update_resource_server(
            UserPoolId=pool_id, Identifier=full_id, Name="full", Scopes=_scopes(101)
        )
    )
    assert got == _length_refusal(_scopes(101)), f"UpdateResourceServer to 101 scopes: {got[0]!r} {got[1][-120:]!r}"
    after = idp.describe_resource_server(UserPoolId=pool_id, Identifier=full_id)["ResourceServer"]
    assert identifiers() == [full_id], f"the pool lists resource servers {identifiers()!r}"
    assert len(after["Scopes"]) == 100, (
        f"the refused update changed the scope count to {len(after['Scopes'])}"
    )

    # The hundredth scope is a real scope: an app client is allowed it and a token carries it.
    last = f"{full_id}/res100"
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=f"{stem}-m2m",
        GenerateSecret=True,
        ExplicitAuthFlows=["ALLOW_CLIENT_TOKEN_AUTH"],
        AllowedOAuthScopes=[last],
    )["UserPoolClient"]
    token = idp.get_client_token(ClientId=app["ClientId"], Secret=app["ClientSecret"], Scopes=[last])
    scope = _payload(token["ClientAuthenticationResult"]["AccessToken"])["scope"].split(" ")
    assert scope == [last], f"a token for the hundredth scope carries scope claim {scope!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
