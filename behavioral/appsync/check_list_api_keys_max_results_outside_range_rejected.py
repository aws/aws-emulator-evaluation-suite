"""list-api-keys-max-results-outside-range-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-api-keys-max-results-outside-range-rejected"
GROUP = "pagination"
SERVICES = ["appsync"]

_RANGE_MESSAGE = "maxResults must be greater than 0 and less than or equal to 25."


def _gone_ok(undo):
    """Cleanup calling ``undo``; only NotFoundException means the resource is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the page-size request was accepted, but it lies outside 0..25")


def _key_ids(appsync, api_id: str, page_size: int) -> list[str]:
    """Every API key id of ``api_id``, read page by page at ``page_size``."""
    ids: list[str] = []
    args = {"apiId": api_id, "maxResults": page_size}
    while True:
        page = appsync.list_api_keys(**args)
        ids.extend(k["id"] for k in page.get("apiKeys", []))
        if not page.get("nextToken"):
            return ids
        args["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListApiKeys serves a page size of 0 and of 25 and refuses 26 and -1 with BadRequestException,
    so a client cannot ask for a page larger than the documented ceiling or a negative one.
    """
    appsync = ctx.client("appsync")
    # The SDK refuses a negative page size before sending it; the service's own answer is graded.
    unchecked = ctx.client("appsync", config=Config(parameter_validation=False))

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-keys-page-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id)))

    made = []
    for label in ("first", "second"):
        key_id = appsync.create_api_key(apiId=api_id, description=f"sim2real {label} key")[
            "apiKey"
        ]["id"]
        ctx.on_cleanup(
            _gone_ok(lambda kid=key_id: appsync.delete_api_key(apiId=api_id, id=kid))
        )
        made.append(key_id)

    for size in (25, 0):
        listed = _key_ids(appsync, api_id, size)
        assert sorted(listed) == sorted(made), (
            f"maxResults={size} listed {len(listed)} key(s), {len(set(listed) & set(made))} of "
            f"the {len(made)} created; expected exactly the created keys"
        )

    one_page = appsync.list_api_keys(apiId=api_id, maxResults=1)
    assert len(one_page["apiKeys"]) == 1 and one_page.get("nextToken"), (
        f"maxResults=1 over two keys returned {len(one_page['apiKeys'])} key(s) and "
        f"nextToken present={bool(one_page.get('nextToken'))}; expected one key and a token"
    )

    for size in (26, -1):
        got = _refusal(lambda s=size: unchecked.list_api_keys(apiId=api_id, maxResults=s))
        assert got == ("BadRequestException", _RANGE_MESSAGE), (
            f"maxResults={size}: expected ('BadRequestException', {_RANGE_MESSAGE!r}), got {got!r}"
        )

    after = _key_ids(appsync, api_id, 25)
    assert sorted(after) == sorted(made), (
        f"after the refused requests the API lists {len(after)} key(s); expected the "
        f"{len(made)} created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
