"""list-resource-servers-empty-next-token-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-resource-servers-empty-next-token-rejected'
GROUP = 'pagination'
SERVICES = ['cognito-idp']

_EMPTY_TOKEN_MESSAGE = (
    "2 validation errors detected: Value '' at 'nextToken' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: [\\S]+; Value '' at 'nextToken' failed to "
    "satisfy constraint: Member must have length greater than or equal to 1"
)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; raises if the call succeeds."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop(undo_call, missing: str):
    def undo() -> None:
        try:
            undo_call()
        except ClientError as err:
            if err.response["Error"]["Code"] != missing:
                raise
    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListResourceServers pages one server at a time with the token it returns, and refuses an
    empty NextToken rather than reading it as a request for the first page.
    """
    # The SDK's own length check is off so the empty token reaches the service.
    idp = ctx.client("cognito-idp", config=Config(parameter_validation=False))
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-lrs-tok-"), UserPoolTier="LITE",
        UserPoolTags={"sim2real": "pagination"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))

    wanted = set()
    for label in ("orders", "billing"):
        ident = f"sim2real-{label}"
        idp.create_resource_server(
            UserPoolId=pool_id, Identifier=ident, Name=f"{label} api",
            Scopes=[{"ScopeName": "read", "ScopeDescription": f"read {label}"}],
        )
        ctx.on_cleanup(_drop(
            lambda i=ident: idp.delete_resource_server(UserPoolId=pool_id, Identifier=i),
            "ResourceNotFoundException",
        ))
        wanted.add(ident)

    first = idp.list_resource_servers(UserPoolId=pool_id, MaxResults=1)
    assert len(first["ResourceServers"]) == 1, (
        f"MaxResults=1 returned {len(first['ResourceServers'])} servers"
    )
    token = first.get("NextToken")
    assert token, f"a one-item first page of two servers carried no NextToken: {first!r}"
    second = idp.list_resource_servers(UserPoolId=pool_id, MaxResults=1, NextToken=token)
    seen = [s["Identifier"] for s in first["ResourceServers"] + second["ResourceServers"]]
    assert sorted(seen) == sorted(wanted), (
        f"two one-item pages returned {seen!r}, expected each of {sorted(wanted)!r} once"
    )

    got = _refusal(lambda: idp.list_resource_servers(
        UserPoolId=pool_id, MaxResults=1, NextToken=""))
    assert got == ("InvalidParameterException", _EMPTY_TOKEN_MESSAGE), (
        f"an empty NextToken was refused with {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
