"""create-resource-server-scope-name-length-bound-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resource-server-scope-name-length-bound-rejected"
GROUP = "resource-servers"
SERVICES = ["cognito-idp"]

_LIMIT = 256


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
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _brief(text: str) -> str:
    return f"{len(text)} chars, {text[:90]!r}...{text[-40:]!r}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A resource server scope name of 256 characters is stored whole; one of 257 or of 0 refuses
    the whole CreateResourceServer call, leaving no resource server behind.
    """
    idp = ctx.client("cognito-idp")
    unchecked = ctx.client("cognito-idp", config=Config(parameter_validation=False))

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rsbound-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    at_limit = "q" * _LIMIT
    kept_id = ctx.unique_name("sim2real-api-kept-")
    idp.create_resource_server(
        UserPoolId=pool_id,
        Identifier=kept_id,
        Name="bound accepted",
        Scopes=[{"ScopeName": at_limit, "ScopeDescription": "name at the upper length bound"}],
    )
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_resource_server(UserPoolId=pool_id, Identifier=kept_id),
            "ResourceNotFoundException",
        )
    )
    stored = idp.describe_resource_server(UserPoolId=pool_id, Identifier=kept_id)
    names = [s["ScopeName"] for s in stored["ResourceServer"]["Scopes"]]
    assert names == [at_limit], f"stored scope names were {[_brief(n) for n in names]}"

    over_limit = "q" * (_LIMIT + 1)
    refused_id = ctx.unique_name("sim2real-api-over-")
    got = _refusal(
        lambda: unchecked.create_resource_server(
            UserPoolId=pool_id,
            Identifier=refused_id,
            Name="bound exceeded",
            Scopes=[
                {"ScopeName": "fine", "ScopeDescription": "a legal scope"},
                {"ScopeName": over_limit, "ScopeDescription": "one past the upper bound"},
            ],
        )
    )
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{over_limit}' at 'scopes.2.member.scopeName' "
        f"failed to satisfy constraint: Member must have length less than or equal to {_LIMIT}",
    )
    assert got == want, f"a {_LIMIT + 1}-character scope name gave {got[0]!r}, {_brief(got[1])}"

    empty_id = ctx.unique_name("sim2real-api-empty-")
    got = _refusal(
        lambda: unchecked.create_resource_server(
            UserPoolId=pool_id,
            Identifier=empty_id,
            Name="bound undershot",
            Scopes=[{"ScopeName": "", "ScopeDescription": "an empty scope name"}],
        )
    )
    want = (
        "InvalidParameterException",
        "2 validation errors detected: Value '' at 'scopes.1.member.scopeName' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: "
        "[\\x21\\x23-\\x2E\\x30-\\x5B\\x5D-\\x7E]+; Value '' at 'scopes.1.member.scopeName' "
        "failed to satisfy constraint: Member must have length greater than or equal to 1",
    )
    assert got == want, f"an empty scope name gave {got!r}"

    for gone in (refused_id, empty_id):
        got = _refusal(lambda i=gone: idp.describe_resource_server(UserPoolId=pool_id, Identifier=i))
        want = ("ResourceNotFoundException", f"{gone} does not exist in user pool {pool_id}.")
        assert got == want, (
            f"a resource server whose create was refused read back as {got!r}"
        )

    listed = idp.list_resource_servers(UserPoolId=pool_id, MaxResults=50)
    identifiers = sorted(r["Identifier"] for r in listed["ResourceServers"])
    assert identifiers == [kept_id], f"the pool lists resource servers {identifiers!r}"
    assert "NextToken" not in listed, f"a one-server listing paged: {listed.get('NextToken')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
