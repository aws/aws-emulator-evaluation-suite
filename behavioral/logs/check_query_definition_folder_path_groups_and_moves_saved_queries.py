"""query-definition-folder-path-groups-and-moves-saved-queries."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-definition-folder-path-groups-and-moves-saved-queries"
GROUP = "query-definitions"
SERVICES = ["logs"]

_QUERY = "fields @timestamp, @message | sort @timestamp desc | limit 10"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _names_under(logs, prefix: str) -> dict:
    """``{name: queryDefinitionId}`` for every saved query whose name starts with ``prefix``."""
    found, token = {}, None
    while True:
        kwargs = {"queryDefinitionNamePrefix": prefix, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = logs.describe_query_definitions(**kwargs)
        for qd in page["queryDefinitions"]:
            found[qd["name"]] = qd["queryDefinitionId"]
        token = page.get("nextToken")
        if not token:
            return found


def _wait_for(logs, prefix: str, expected: dict, ctx) -> dict:
    """Poll the prefix listing until it equals ``expected``; raise with the last answer."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(60.0, left - 30.0))
    got = _names_under(logs, prefix)
    while got != expected:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"prefix {prefix!r} listed {sorted(got)!r}, expected {sorted(expected)!r}"
            )
        time.sleep(1.0)
        got = _names_under(logs, prefix)
    return got


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A saved query named `<folder>/<name>` is listed under its folder's prefix, the folder path
    is kept verbatim, and renaming it into another folder by id moves it there under the same id.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_Insights-Saving-Queries.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutQueryDefinition.html
    """
    logs = ctx.client("logs")
    root = ctx.unique_name("sim2real-qfolder-")
    # A name prefix may not end with "/", so a folder is listed by its path without one.
    reports = f"{root}/reports"
    audit = f"{root}/audit"

    ids = {}
    for name in (f"{reports}/daily", f"{reports}/weekly", f"{audit}/logins"):
        qid = logs.put_query_definition(name=name, queryString=_QUERY)["queryDefinitionId"]
        ctx.on_cleanup(_teardown(
            lambda q=qid: logs.delete_query_definition(queryDefinitionId=q),
            "ResourceNotFoundException",
        ))
        assert isinstance(qid, str) and 1 <= len(qid) <= 256, f"queryDefinitionId {qid!r}"
        ids[name] = qid
    assert len(set(ids.values())) == 3, f"three saves returned ids {sorted(ids.values())!r}"

    in_reports = _wait_for(
        logs, reports, {f"{reports}/daily": ids[f"{reports}/daily"],
                        f"{reports}/weekly": ids[f"{reports}/weekly"]}, ctx,
    )
    assert f"{audit}/logins" not in in_reports, f"reports folder lists {sorted(in_reports)!r}"
    _wait_for(logs, audit, {f"{audit}/logins": ids[f"{audit}/logins"]}, ctx)

    # The whole tree sits under the root folder, nested folders included.
    _wait_for(logs, root, ids, ctx)

    moved_name = f"{audit}/weekly"
    moved = logs.put_query_definition(
        name=moved_name, queryDefinitionId=ids[f"{reports}/weekly"], queryString=_QUERY
    )["queryDefinitionId"]
    assert moved == ids[f"{reports}/weekly"], (
        f"renaming by id returned id {moved!r}, not the saved query's own id"
    )

    _wait_for(logs, reports, {f"{reports}/daily": ids[f"{reports}/daily"]}, ctx)
    _wait_for(
        logs, audit, {f"{audit}/logins": ids[f"{audit}/logins"], moved_name: moved}, ctx,
    )

    page = logs.describe_query_definitions(queryDefinitionNamePrefix=moved_name)
    rows = [q for q in page["queryDefinitions"] if q["queryDefinitionId"] == moved]
    assert len(rows) == 1, f"the moved query read back as {page['queryDefinitions']!r}"
    assert rows[0]["name"] == moved_name and rows[0]["queryString"] == _QUERY, (
        f"the moved query reads name {rows[0]['name']!r}, query {rows[0]['queryString']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
