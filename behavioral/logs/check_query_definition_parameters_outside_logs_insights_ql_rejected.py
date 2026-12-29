"""query-definition-parameters-outside-logs-insights-ql-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'query-definition-parameters-outside-logs-insights-ql-rejected'
GROUP = 'query-definitions'
SERVICES = ['logs']


_DEFINITION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_REQUEST_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _request_id(message: str) -> str:
    """The per-call Request ID the error envelope carries, shape-checked."""
    rid = message.rsplit("Request ID: ", 1)[-1].split(";", 1)[0]
    assert _REQUEST_ID.fullmatch(rid), f"no request id of the expected shape in {message!r}"
    return rid


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(Error.Code, Error.Message) that ``fn`` raised; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the save to be refused, but it returned {result!r}")


def _names(logs, prefix: str, language: str) -> dict:
    """Saved queries of ``language`` under ``prefix``, by name to record, across all pages."""
    found: dict = {}
    token = None
    while True:
        kwargs = {"queryDefinitionNamePrefix": prefix, "queryLanguage": language,
                  "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = logs.describe_query_definitions(**kwargs)
        for d in page.get("queryDefinitions", []):
            found[d["name"]] = d
        token = page.get("nextToken")
        if not token:
            return found


def _until(ctx, read, ok, what: str):
    """Poll ``read()`` until ``ok`` holds of it; fail naming ``what`` and the last reading."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached after {cap:.0f}s; last read {got!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Query parameters are accepted only on a Logs Insights QL definition: the same parameter on
    an OpenSearch SQL definition fails InvalidParameterException and nothing is saved.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutQueryDefinition.html
    """
    logs = ctx.client("logs")
    base = ctx.unique_name("sim2real-qdpar")
    insights_name = f"{base}-cwli"
    sql_name = f"{base}-sql"
    parameter = [{"name": "level", "defaultValue": "ERROR", "description": "severity to match"}]

    saved = logs.put_query_definition(
        name=insights_name,
        queryLanguage="CWLI",
        queryString="fields @message | filter level = '{{level}}' | limit 10",
        parameters=parameter,
    )["queryDefinitionId"]
    ctx.on_cleanup(_teardown(
        lambda i=saved: logs.delete_query_definition(queryDefinitionId=i),
        "ResourceNotFoundException",
    ))
    assert _DEFINITION_ID.fullmatch(saved), (
        f"the saved query's id {saved!r} is not a lowercase UUID"
    )

    plain_sql_name = f"{base}-sql-plain"
    plain_sql = logs.put_query_definition(
        name=plain_sql_name,
        queryLanguage="SQL",
        queryString="SELECT `@message` FROM `logs` LIMIT 10",
    )["queryDefinitionId"]
    ctx.on_cleanup(_teardown(
        lambda i=plain_sql: logs.delete_query_definition(queryDefinitionId=i),
        "ResourceNotFoundException",
    ))
    assert _DEFINITION_ID.fullmatch(plain_sql), (
        f"the parameterless SQL query's id {plain_sql!r} is not a lowercase UUID"
    )

    def save_sql():
        out = logs.put_query_definition(
            name=sql_name,
            queryLanguage="SQL",
            queryString="SELECT `@message` FROM `logs` WHERE level = '{{level}}' LIMIT 10",
            parameters=parameter,
        )
        # Only a target that wrongly accepts reaches here; delete what it saved.
        ctx.on_cleanup(_teardown(
            lambda i=out["queryDefinitionId"]: logs.delete_query_definition(queryDefinitionId=i),
            "ResourceNotFoundException",
        ))
        return out

    got = _refusal(save_sql)
    code = "InvalidParameterException"
    text = "Parameters are only supported for CWLI query language"
    rid = _request_id(got[1] or "")
    want = (f"{text} (Service: AWSLogs; Status Code: 400; Error Code: {code}; "
            f"Request ID: {rid}; Proxy: null)")
    assert got == (code, want), (
        f"saving parameters on an SQL definition returned {got!r}"
    )

    insights = _until(
        ctx,
        lambda: _names(logs, base, "CWLI"),
        lambda found: insights_name in found,
        "the Logs Insights QL definition listing",
    )
    assert insights[insights_name]["queryDefinitionId"] == saved, (
        f"{insights_name!r} listed with id {insights[insights_name]['queryDefinitionId']!r}"
    )
    assert insights[insights_name].get("parameters") == parameter, (
        f"the accepted parameters read back as {insights[insights_name].get('parameters')!r}"
    )
    sql = _until(
        ctx,
        lambda: _names(logs, base, "SQL"),
        lambda found: plain_sql_name in found,
        "the parameterless SQL definition listing",
    )
    assert sql[plain_sql_name]["queryDefinitionId"] == plain_sql, (
        f"{plain_sql_name!r} listed with id {sql[plain_sql_name]['queryDefinitionId']!r}"
    )
    assert set(sql) == {plain_sql_name}, f"the SQL listing under {base!r} holds {sorted(sql)!r}"
    assert sql_name not in sql, f"the refused SQL definition was saved: {sql[sql_name]!r}"
    assert sql_name not in insights, f"the refused name was saved as CWLI: {insights[sql_name]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
