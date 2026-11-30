"""query-definition-parameters-and-language-round-trip-through-update."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'query-definition-parameters-and-language-round-trip-through-update'
GROUP = 'query-definitions'
SERVICES = ['logs']


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _find_definition(logs, prefix: str, definition_id: str) -> dict | None:
    """The saved definition with ``definition_id`` among those whose name starts with ``prefix``."""
    kwargs = {"queryDefinitionNamePrefix": prefix, "maxResults": 1000}
    while True:
        page = logs.describe_query_definitions(**kwargs)
        for item in page.get("queryDefinitions", []):
            if item["queryDefinitionId"] == definition_id:
                return item
        token = page.get("nextToken")
        if not token:
            return None
        kwargs["nextToken"] = token


def _await_definition(logs, prefix: str, definition_id: str, expect_name: str) -> dict:
    """Poll until the saved definition is listed under ``expect_name``."""
    deadline = time.monotonic() + 60
    seen = None
    while time.monotonic() < deadline:
        seen = _find_definition(logs, prefix, definition_id)
        if seen is not None and seen.get("name") == expect_name:
            return seen
        time.sleep(2)
    raise AssertionError(f"definition never listed under name {expect_name!r}; last read {seen!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A saved Logs Insights QL definition returns its language, log groups, query string and
    parameters as given, and an update by id replaces every member under the same id.
    """
    logs = ctx.client("logs")
    first_group = ctx.unique_name("sim2real-qdef-a-")
    second_group = ctx.unique_name("sim2real-qdef-b-")
    for group in (first_group, second_group):
        logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                                 "ResourceNotFoundException"))

    prefix = ctx.unique_name("sim2real-qdef-")
    created_name = f"{prefix}/saved"
    query_string = (
        "fields @timestamp, @message | filter level = {{level}} | limit {{rows}}"
    )
    parameters = [
        {"name": "level", "defaultValue": "ERROR", "description": "severity to keep"},
        {"name": "rows", "defaultValue": "25"},
    ]
    created = logs.put_query_definition(
        queryLanguage="CWLI",
        name=created_name,
        logGroupNames=[first_group, second_group],
        queryString=query_string,
        parameters=parameters,
    )
    definition_id = created["queryDefinitionId"]
    ctx.on_cleanup(_teardown(
        lambda d=definition_id: logs.delete_query_definition(queryDefinitionId=d),
        "ResourceNotFoundException"))
    assert isinstance(definition_id, str) and definition_id, (
        f"PutQueryDefinition returned no queryDefinitionId: {created!r}"
    )

    saved = _await_definition(logs, prefix, definition_id, created_name)
    assert saved.get("queryLanguage") == "CWLI", (
        f"queryLanguage read back as {saved.get('queryLanguage')!r}, expected 'CWLI'"
    )
    assert saved.get("queryString") == query_string, (
        f"queryString read back as {saved.get('queryString')!r}, expected {query_string!r}"
    )
    assert sorted(saved.get("logGroupNames", [])) == sorted([first_group, second_group]), (
        f"logGroupNames read back as {saved.get('logGroupNames')!r}"
    )
    assert saved.get("parameters") == parameters, (
        f"parameters read back as {saved.get('parameters')!r}, expected {parameters!r}"
    )

    updated_name = f"{prefix}/renamed"
    updated_query = "fields @message | limit 5"
    again = logs.put_query_definition(
        queryDefinitionId=definition_id,
        queryLanguage="CWLI",
        name=updated_name,
        logGroupNames=[second_group],
        queryString=updated_query,
    )
    assert again["queryDefinitionId"] == definition_id, (
        "an update by queryDefinitionId must keep the id; a different id came back"
    )

    after = _await_definition(logs, prefix, definition_id, updated_name)
    assert after.get("queryString") == updated_query, (
        f"queryString after update is {after.get('queryString')!r}, expected {updated_query!r}"
    )
    assert after.get("logGroupNames") == [second_group], (
        f"logGroupNames after update is {after.get('logGroupNames')!r}, expected only the second group"
    )
    assert not after.get("parameters"), (
        f"an update that omits parameters left {after.get('parameters')!r} on the definition"
    )
    assert _find_definition(logs, f"{prefix}/saved", definition_id) is None, (
        "the old name still lists the definition after it was renamed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
