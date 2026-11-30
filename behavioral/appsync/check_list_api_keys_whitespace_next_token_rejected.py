"""list-api-keys-whitespace-next-token-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-api-keys-whitespace-next-token-rejected"
GROUP = "pagination"
SERVICES = ["appsync"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(
        f"expected a refusal, but the call returned {len(result.get('apiKeys', []))} key(s)"
    )


def _all_key_ids(appsync, api_id: str) -> set[str]:
    ids: set[str] = set()
    token = None
    while True:
        kwargs = {"apiId": api_id}
        if token:
            kwargs["nextToken"] = token
        page = appsync.list_api_keys(**kwargs)
        ids.update(k["id"] for k in page["apiKeys"])
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListApiKeys refuses a nextToken holding whitespace, while the token it issued pages on to
    the remaining key, so the cursor grammar is enforced without breaking real pagination.
    """
    appsync = ctx.client("appsync")
    name = ctx.unique_name("sim2real-keypage-")
    api = appsync.create_graphql_api(
        name=name, authenticationType="API_KEY", tags={"sim2real": CHECK}
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )

    created: set[str] = set()
    for label in ("first", "second"):
        key = appsync.create_api_key(apiId=api_id, description=f"sim2real {label}")["apiKey"]
        created.add(key["id"])
        ctx.on_cleanup(
            _teardown(
                lambda kid=key["id"]: appsync.delete_api_key(apiId=api_id, id=kid),
                "NotFoundException",
            )
        )
    assert len(created) == 2, f"two creates returned {len(created)} distinct key id(s)"

    first = appsync.list_api_keys(apiId=api_id, maxResults=1)
    assert len(first["apiKeys"]) == 1, f"maxResults=1 returned {len(first['apiKeys'])} keys"
    token = first.get("nextToken")
    assert token, "a first page of one key out of two carried no nextToken"
    assert not any(c.isspace() for c in token), "the issued nextToken itself holds whitespace"

    code, message = _refusal(
        lambda: appsync.list_api_keys(apiId=api_id, maxResults=1, nextToken="page two")
    )
    assert (code, message) == ("BadRequestException", "Invalid pagination token given."), (
        f"a nextToken holding a space was refused with {code!r}: {message!r}"
    )

    second = appsync.list_api_keys(apiId=api_id, maxResults=1, nextToken=token)
    assert len(second["apiKeys"]) == 1, (
        f"the issued nextToken returned {len(second['apiKeys'])} keys, expected 1"
    )
    paged = {first["apiKeys"][0]["id"], second["apiKeys"][0]["id"]}
    assert paged == created, (
        f"the two pages covered {len(paged & created)} of the 2 created keys"
    )

    listed = _all_key_ids(appsync, api_id)
    assert listed == created, (
        f"a full listing holds {len(listed)} key(s), {len(listed & created)} of them created here"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
