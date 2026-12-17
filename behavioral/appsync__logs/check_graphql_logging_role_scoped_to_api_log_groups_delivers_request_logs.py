"""graphql-logging-role-scoped-to-api-log-groups-delivers-request-logs."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "graphql-logging-role-scoped-to-api-log-groups-delivers-request-logs"
GROUP = "observability"
SERVICES = ["appsync", "logs"]

_SDL = (
    "type Query {\n  echo(note: String!): String\n  refuse(note: String!): String\n}\n"
    "schema { query: Query }\n"
)

_ECHO_JS = (
    "export function request(ctx) {\n"
    "  return { payload: ctx.args.note };\n"
    "}\n"
    "export function response(ctx) {\n"
    "  return ctx.result;\n"
    "}\n"
)

_REFUSE_JS = (
    "import { util } from '@aws-appsync/utils';\n"
    "export function request(ctx) {\n"
    "  return { payload: ctx.args.note };\n"
    "}\n"
    "export function response(ctx) {\n"
    "  util.error('refused on purpose', 'Refusal');\n"
    "}\n"
)

_LOG_ACTIONS = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]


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


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 120.0) -> None:
    """Delete ``name`` until several consecutive reads find it absent; raise if it keeps coming back."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(2.0)


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _scoped_logging_role(ctx, iam) -> str:
    """A role AppSync may assume whose only grant is writing log groups under /aws/appsync/apis/."""
    name = ctx.unique_name("sim2real-xsvc-gqllog-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: _delete_role(iam, n), "NoSuchEntity"))
    groups = (f"arn:{arn.split(':')[1]}:logs:{ctx.region}:{ctx.account}"
              ":log-group:/aws/appsync/apis/*")
    iam.put_role_policy(
        RoleName=name,
        PolicyName="appsync-api-logs",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": _LOG_ACTIONS,
                           "Resource": [groups, f"{groups}:*"]}],
        }),
    )
    return arn


def _ssl_context(verify):
    """The TLS context ``ctx.http_verify`` asks for: verified, unverified or a CA bundle path."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _post_query(ctx, url: str, api_key: str, field: str, note: str) -> tuple[int, dict, str]:
    """POST one GraphQL query; returns (status, body, x-amzn-RequestId)."""
    routed, route_headers = ctx.endpoint_route(url)
    req = urllib.request.Request(
        routed,
        data=json.dumps({"query": f"query($n: String!) {{ {field}(note: $n) }}",
                         "variables": {"n": note}}).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "x-api-key": api_key, **route_headers},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            status, raw, headers = resp.status, resp.read(), resp.headers
    except urllib.error.HTTPError as exc:
        status, raw, headers = exc.code, exc.read(), exc.headers
    return status, json.loads(raw or b"{}"), headers.get("x-amzn-RequestId", "")


def _events_naming(logs, group: str, request_id: str) -> list[dict]:
    """Parsed log events of ``group`` whose requestId is ``request_id``; [] while the group is absent."""
    found = []
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{request_id}"')
        for page in pages:
            for event in page["events"]:
                try:
                    parsed = json.loads(event["message"])
                except ValueError:
                    continue
                if parsed.get("requestId") == request_id:
                    found.append(parsed)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return found


def _field_events(events: list[dict]) -> list[dict]:
    """The events that describe one resolved field rather than the request as a whole."""
    return [e for e in events if e.get("fieldName") or e.get("path")]


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:metrics",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """With a logging role granting writes to /aws/appsync/apis/* log groups and fieldLogLevel
    ERROR, AppSync logs the erroring field into /aws/appsync/apis/{apiId} and no field of a clean
    query, in log streams that list in Last Event Time order.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/monitoring.html
    """
    appsync = ctx.client("appsync")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _scoped_logging_role(ctx, iam)

    name = ctx.unique_name("sim2real-xsvc-gqllog-")
    api = appsync.create_graphql_api(
        name=name, authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    group = f"/aws/appsync/apis/{api_id}"
    ctx.on_cleanup(lambda g=group: _reap_log_group(logs, g))
    ctx.on_cleanup(_teardown(lambda a=api_id: appsync.delete_graphql_api(apiId=a),
                             "NotFoundException"))
    url = api["uris"]["GRAPHQL"]

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    status = {}
    schema_deadline = time.monotonic() + min(90.0, max(10.0, (ctx.time_left() or 300) - 120))
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED") or time.monotonic() > schema_deadline:
            break
        time.sleep(1)
    assert status.get("status") == "SUCCESS", f"schema creation ended as {status!r}"
    appsync.create_data_source(apiId=api_id, name="local_values", type="NONE")
    js = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="echo",
                            dataSourceName="local_values", code=_ECHO_JS, runtime=js)
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="refuse",
                            dataSourceName="local_values", code=_REFUSE_JS, runtime=js)
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    updated = appsync.update_graphql_api(
        apiId=api_id, name=name, authenticationType="API_KEY",
        logConfig={"fieldLogLevel": "ERROR", "cloudWatchLogsRoleArn": role_arn,
                   "excludeVerboseContent": True},
    )["graphqlApi"]["logConfig"]
    assert (updated["fieldLogLevel"], updated["cloudWatchLogsRoleArn"]) == ("ERROR", role_arn), (
        f"UpdateGraphqlApi stored logConfig level {updated.get('fieldLogLevel')!r}, "
        f"role matches: {updated.get('cloudWatchLogsRoleArn') == role_arn}")

    def erroring_query_logged(note: str, attempts: int) -> tuple[list[dict], float]:
        """Send the erroring query until its field log arrives; returns (events, latency)."""
        for attempt in range(attempts):
            status_code, body, request_id = _post_query(ctx, url, api_key, "refuse", note)
            first = (body.get("errors") or [{}])[0]
            assert status_code == 200 and first.get("errorType") == "Refusal", (
                f"the erroring query answered HTTP {status_code}: {body!r}")
            assert request_id, "the erroring response carried no x-amzn-RequestId header"
            started = time.monotonic()
            # The first request after the role is created can precede IAM propagation.
            deadline = started + min(60.0, max(10.0, (ctx.time_left() or 300) - 120))
            while time.monotonic() < deadline:
                events = _field_events(_events_naming(logs, group, request_id))
                if events:
                    return events, time.monotonic() - started
                time.sleep(2)
        raise AssertionError(
            f"none of {attempts} erroring queries produced a field-level log event in {group}")

    # Positive control: the erroring field is logged under the API's own log group.
    first_events, _ = erroring_query_logged(ctx.unique_name("first-"), 4)
    assert {tuple(e.get("path") or ()) for e in first_events} == {("refuse",)}, (
        "field events for the erroring request carry paths "
        f"{sorted({str(e.get('path')) for e in first_events})!r}, expected only ['refuse']")
    assert "GraphQLFieldRuntimeError" in {e.get("logType") for e in first_events}, (
        f"the erroring field's log types were {sorted({str(e.get('logType')) for e in first_events})!r}")

    note = ctx.unique_name("note-")
    clean_status, clean_body, clean_id = _post_query(ctx, url, api_key, "echo", note)
    assert clean_status == 200 and clean_body == {"data": {"echo": note}}, (
        f"the clean query answered HTTP {clean_status}: {clean_body!r}")
    assert clean_id, "the clean response carried no x-amzn-RequestId header"

    # A second erroring query after the clean one proves delivery still flows past it.
    _, latency = erroring_query_logged(ctx.unique_name("last-"), 1)
    window_end = time.monotonic() + max(10.0, 3 * latency)
    # The log types AppSync gave the erroring field; a clean query's events carry none of them.
    error_types = {e.get("logType") for e in first_events}
    leaked: list[dict] = []
    while True:
        leaked = [e for e in _events_naming(logs, group, clean_id)
                  if e.get("fieldName") or e.get("path") or e.get("logType") in error_types]
        if leaked or time.monotonic() >= window_end:
            break
        time.sleep(2)
    assert leaked == [], (
        f"fieldLogLevel ERROR logged {len(leaked)} field event(s) for a query with no error, "
        f"of log types {sorted({str(e.get('logType')) for e in leaked})!r}")

    names = [g["logGroupName"] for g in
             logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]]
    assert names == [group], f"log groups under the API's prefix are {names!r}, expected [{group!r}]"
    listed = logs.describe_log_streams(logGroupName=group)["logStreams"]
    ordered = logs.describe_log_streams(logGroupName=group, orderBy="LastEventTime",
                                        descending=True)["logStreams"]
    assert listed, f"log group {group} holds events but lists no log stream"
    assert {s["logStreamName"] for s in ordered} == {s["logStreamName"] for s in listed}, (
        f"ordering by LastEventTime listed {len(ordered)} stream(s), the plain listing {len(listed)}")
    stamps = [s["lastEventTimestamp"] for s in ordered]
    assert stamps == sorted(stamps, reverse=True), (
        f"streams ordered by LastEventTime descending carry lastEventTimestamp {stamps!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
