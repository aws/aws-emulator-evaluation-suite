"""create-resource-server-scopes-above-limit-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resource-server-scopes-above-limit-rejected"
GROUP = "resource-server-limits"
SERVICES = ["cognito-idp"]

_SCOPE_LIMIT = 100


def _scopes(count: int) -> list[dict]:
    return [
        {"ScopeName": f"perm.{n:03d}", "ScopeDescription": f"permission number {n}"}
        for n in range(count)
    ]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A resource server holds no scopes or exactly 100 of them, and 101 scopes are refused
    with nothing stored under the refused identifier.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rs-limit-"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    full_id = "sim2real-api-full"
    idp.create_resource_server(
        UserPoolId=pool_id, Identifier=full_id, Name="full scope set", Scopes=_scopes(_SCOPE_LIMIT)
    )
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_resource_server(UserPoolId=pool_id, Identifier=full_id),
        "ResourceNotFoundException",
    ))

    bare_id = "sim2real-api-bare"
    idp.create_resource_server(UserPoolId=pool_id, Identifier=bare_id, Name="no scopes", Scopes=[])
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_resource_server(UserPoolId=pool_id, Identifier=bare_id),
        "ResourceNotFoundException",
    ))

    over_id = "sim2real-api-over"
    too_many = _scopes(_SCOPE_LIMIT + 1)
    code, message = _refusal(lambda: idp.create_resource_server(
        UserPoolId=pool_id, Identifier=over_id, Name="one scope too many", Scopes=too_many,
    ))
    echoed = ", ".join(
        f"ResourceServerScopeType(scopeName={s['ScopeName']}, scopeDescription={s['ScopeDescription']})"
        for s in too_many
    )
    want_message = (
        f"1 validation error detected: Value '[{echoed}]' at 'scopes' failed to satisfy "
        "constraint: Member must have length less than or equal to 100"
    )
    assert (code, message) == ("InvalidParameterException", want_message), (
        f"101 scopes gave {code!r} / ...{message[-160:]!r}"
    )

    missing = _refusal(lambda: idp.describe_resource_server(UserPoolId=pool_id, Identifier=over_id))
    assert missing == (
        "ResourceNotFoundException",
        f"{over_id} does not exist in user pool {pool_id}.",
    ), f"the refused resource server was read back as {missing!r}"

    full = idp.describe_resource_server(UserPoolId=pool_id, Identifier=full_id)["ResourceServer"]
    stored = sorted(s["ScopeName"] for s in full["Scopes"])
    want = sorted(s["ScopeName"] for s in _scopes(_SCOPE_LIMIT))
    assert stored == want, f"the 100-scope server stores {len(stored)} scopes, first {stored[:3]!r}"

    bare = idp.describe_resource_server(UserPoolId=pool_id, Identifier=bare_id)["ResourceServer"]
    assert not bare.get("Scopes"), f"the server created with no scopes reads back {bare.get('Scopes')!r}"

    listed = set()
    for page in idp.get_paginator("list_resource_servers").paginate(UserPoolId=pool_id, MaxResults=50):
        listed.update(rs["Identifier"] for rs in page["ResourceServers"])
    assert listed == {full_id, bare_id}, f"the pool lists resource servers {sorted(listed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
