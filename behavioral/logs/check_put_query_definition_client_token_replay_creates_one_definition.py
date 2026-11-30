"""put-query-definition-client-token-replay-creates-one-definition."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-query-definition-client-token-replay-creates-one-definition"
GROUP = "idempotency"
SERVICES = ["logs"]

_QUERY = "fields @timestamp, @message | sort @timestamp desc | limit 20"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises, without the trailing request details."""
    try:
        result = fn()
    except ClientError as exc:
        message = exc.response["Error"].get("Message", "")
        return exc.response["Error"]["Code"], message.split(" (Service: ")[0]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _named(logs, name: str) -> list[dict]:
    """Every saved query definition whose name is exactly ``name``."""
    found, token = [], None
    while True:
        kwargs = {"queryDefinitionNamePrefix": name, "maxResults": 1000}
        if token:
            kwargs["nextToken"] = token
        page = logs.describe_query_definitions(**kwargs)
        found += [d for d in page["queryDefinitions"] if d["name"] == name]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating PutQueryDefinition with the same client token and parameters returns the first
    definition's id and saves nothing more, while a fresh token is refused as a duplicate name.
    """
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-behav-qdef-")
    token = str(uuid.uuid4())

    def put(client_token: str) -> str:
        return logs.put_query_definition(
            name=name, queryString=_QUERY, clientToken=client_token
        )["queryDefinitionId"]

    first = put(token)
    ctx.on_cleanup(_teardown(lambda i=first: logs.delete_query_definition(queryDefinitionId=i),
                             "ResourceNotFoundException"))
    replay = put(token)
    if replay != first:
        ctx.on_cleanup(_teardown(
            lambda i=replay: logs.delete_query_definition(queryDefinitionId=i),
            "ResourceNotFoundException"))
    assert replay == first, "the replayed call returned a different query definition id"

    saved = [d["queryDefinitionId"] for d in _named(logs, name)]
    assert saved == [first], (
        f"after a replay, {len(saved)} definition(s) carry the name; expected only the first"
    )

    def put_fresh() -> str:
        accepted = put(str(uuid.uuid4()))
        ctx.on_cleanup(_teardown(
            lambda i=accepted: logs.delete_query_definition(queryDefinitionId=i),
            "ResourceNotFoundException"))
        return accepted

    got = _refusal(put_fresh)
    assert got == ("InvalidParameterException", f"A query with this name [{name}] already exists."), (
        f"the same parameters under a new client token answered {got!r}, "
        "expected the duplicate-name refusal"
    )

    stored = _named(logs, name)
    assert [(d["queryDefinitionId"], d["queryString"]) for d in stored] == [(first, _QUERY)], (
        f"after the refused call the name reads back as {stored!r}, "
        "expected the first definition alone and unchanged"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
