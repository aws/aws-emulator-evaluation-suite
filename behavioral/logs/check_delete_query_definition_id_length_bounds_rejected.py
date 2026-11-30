"""delete-query-definition-id-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-query-definition-id-length-bounds-rejected'
GROUP = 'query-definitions'
SERVICES = ['logs']

_LENGTH_MSG = (
    "1 validation error detected: Value at 'queryDefinitionId' failed to satisfy constraint: "
    "Member must have length {}"
)
# The not-found message embeds the request id between these two fixed parts.
_NOT_FOUND_HEAD = (
    "Query definition id is invalid. (Service: AWSLogs; Status Code: 400; "
    "Error Code: ResourceNotFoundException; Request ID: "
)
_NOT_FOUND_TAIL = "; Proxy: null)"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_definition(logs, definition_id: str):
    def run_undo() -> None:
        try:
            logs.delete_query_definition(queryDefinitionId=definition_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _ids_named(logs, name: str) -> list[str]:
    found: list[str] = []
    kwargs = {"queryDefinitionNamePrefix": name}
    while True:
        page = logs.describe_query_definitions(**kwargs)
        found += [d["queryDefinitionId"] for d in page["queryDefinitions"] if d["name"] == name]
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


def _listing_settles(logs, name: str, want: list[str]) -> list[str]:
    """Poll the listing for ``name`` until it equals ``want``; return the last read either way."""
    seen: list[str] = []
    for attempt in range(8):
        seen = _ids_named(logs, name)
        if seen == want:
            return seen
        time.sleep(min(2**attempt, 8))
    return seen


def _assert_not_found(code: str, msg: str, what: str) -> None:
    assert code == "ResourceNotFoundException", f"{what}: code {code!r}"
    assert msg.startswith(_NOT_FOUND_HEAD) and msg.endswith(_NOT_FOUND_TAIL), (
        f"{what}: message {msg!r}"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteQueryDefinition refuses an empty or 257-character id on length, while a 256-character
    id passes validation and is answered not-found; the definition survives the refusals and its
    own id deletes it.
    """
    logs = ctx.client("logs")
    unchecked = ctx.client("logs", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-behav-qdlen-")

    definition_id = logs.put_query_definition(
        name=name, queryString="fields @timestamp | sort @timestamp desc | limit 3"
    )["queryDefinitionId"]
    ctx.on_cleanup(_drop_definition(logs, definition_id))

    got = _refusal(lambda: unchecked.delete_query_definition(queryDefinitionId=""))
    assert got == ("InvalidParameterException", _LENGTH_MSG.format("greater than or equal to 1")), (
        f"an empty id was refused with {got!r}"
    )

    got = _refusal(lambda: logs.delete_query_definition(queryDefinitionId="d" * 257))
    assert got == ("InvalidParameterException", _LENGTH_MSG.format("less than or equal to 256")), (
        f"a 257-character id was refused with {got!r}"
    )

    code, msg = _refusal(lambda: logs.delete_query_definition(queryDefinitionId="d" * 256))
    _assert_not_found(code, msg, "a 256-character id")

    survivors = _listing_settles(logs, name, [definition_id])
    assert survivors == [definition_id], (
        f"after the refused deletes the definition list held {len(survivors)} entries, expected 1"
    )

    deleted = logs.delete_query_definition(queryDefinitionId=definition_id)
    assert deleted.get("success") is True, f"deleting by its own id answered {deleted!r}"

    remaining = _listing_settles(logs, name, [])
    assert remaining == [], f"{len(remaining)} definition(s) still listed after the delete"

    code, msg = _refusal(lambda: logs.delete_query_definition(queryDefinitionId=definition_id))
    _assert_not_found(code, msg, "a second delete of the same id")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
