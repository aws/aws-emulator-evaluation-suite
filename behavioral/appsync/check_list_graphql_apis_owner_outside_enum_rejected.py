"""list-graphql-apis-owner-outside-enum-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-graphql-apis-owner-outside-enum-rejected"
GROUP = "listing-filters"
SERVICES = ["appsync"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _api_ids(client, owner: str) -> set[str]:
    """Every API id ListGraphqlApis returns for ``owner``, across all pages."""
    ids: set[str] = set()
    token = None
    while True:
        kwargs = {"owner": owner, "maxResults": 25}
        if token:
            kwargs["nextToken"] = token
        page = client.list_graphql_apis(**kwargs)
        ids.update(a["apiId"] for a in page["graphqlApis"])
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListGraphqlApis filters by owner only with CURRENT_ACCOUNT or OTHER_ACCOUNTS; any other
    owner value is refused rather than ignored, so a filter typo never lists every API.
    """
    appsync = ctx.client("appsync")
    unchecked = ctx.client("appsync", config=Config(parameter_validation=False))

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-owner-"),
        authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    mine = _api_ids(appsync, "CURRENT_ACCOUNT")
    assert api_id in mine, f"owner=CURRENT_ACCOUNT omitted the API just created ({len(mine)} ids)"
    shared = _api_ids(appsync, "OTHER_ACCOUNTS")
    assert api_id not in shared, "owner=OTHER_ACCOUNTS listed an API this account owns"

    for value in ("ANY_ACCOUNT", "current_account"):
        code, message = _refusal(lambda v=value: unchecked.list_graphql_apis(owner=v))
        assert (code, message) == ("BadRequestException", "Invalid owner input."), (
            f"owner={value!r} answered {code!r}: {message!r}"
        )

    still = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]
    assert still["apiId"] == api_id, f"the API read back as {still['apiId']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
