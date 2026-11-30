"""list-resource-servers-max-results-outside-range-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resource-servers-max-results-outside-range-rejected"
GROUP = "resource-servers"
SERVICES = ["cognito-idp"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_pool(idp, pool_id: str):
    def run_undo() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListResourceServers pages with a MaxResults of 1 and of 50, and refuses 0 and 51,
    the values just outside the documented 1..50 range, with a validation error.
    """
    # The SDK refuses a below-minimum integer locally; the service must be asked itself.
    idp = ctx.client("cognito-idp", config=Config(parameter_validation=False))
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rsmax-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))

    made = set()
    for label in ("alpha", "beta"):
        ident = f"https://{label}.example.com"
        idp.create_resource_server(UserPoolId=pool_id, Identifier=ident, Name=f"rs-{label}")
        ctx.on_cleanup(
            lambda i=ident: idp.delete_resource_server(UserPoolId=pool_id, Identifier=i)
        )
        made.add(ident)

    one = idp.list_resource_servers(UserPoolId=pool_id, MaxResults=1)
    assert len(one["ResourceServers"]) == 1, (
        f"MaxResults=1 returned {len(one['ResourceServers'])} resource servers"
    )
    assert one.get("NextToken"), f"MaxResults=1 over two servers gave no NextToken: {one!r}"
    rest = idp.list_resource_servers(UserPoolId=pool_id, MaxResults=1, NextToken=one["NextToken"])
    paged = {r["Identifier"] for r in one["ResourceServers"] + rest["ResourceServers"]}
    assert paged == made, f"two pages of one held {sorted(paged)!r}, expected {sorted(made)!r}"

    full = idp.list_resource_servers(UserPoolId=pool_id, MaxResults=50)
    listed = {r["Identifier"] for r in full["ResourceServers"]}
    assert listed == made, f"MaxResults=50 listed {sorted(listed)!r}, expected {sorted(made)!r}"
    assert "NextToken" not in full, f"MaxResults=50 over two servers still paged: {full!r}"

    over = _refusal(lambda: idp.list_resource_servers(UserPoolId=pool_id, MaxResults=51))
    assert over == (
        "InvalidParameterException",
        "1 validation error detected: Value '51' at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 50",
    ), f"MaxResults=51 was refused as {over!r}"

    under = _refusal(lambda: idp.list_resource_servers(UserPoolId=pool_id, MaxResults=0))
    assert under == (
        "InvalidParameterException",
        "1 validation error detected: Value '0' at 'maxResults' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    ), f"MaxResults=0 was refused as {under!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
