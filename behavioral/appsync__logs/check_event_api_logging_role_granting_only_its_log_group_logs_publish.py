"""event-api-logging-role-granting-only-its-log-group-logs-publish."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-api-logging-role-granting-only-its-log-group-logs-publish"
GROUP = "observability"
SERVICES = ["appsync", "logs"]

_KEY_MODE = [{"authType": "API_KEY"}]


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


def _ssl_context(verify):
    """The TLS context matching ``ctx.http_verify`` (a bool or a CA bundle path)."""
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _event_config(log_config: dict | None) -> dict:
    config = {
        "authProviders": _KEY_MODE,
        "connectionAuthModes": _KEY_MODE,
        "defaultPublishAuthModes": _KEY_MODE,
        "defaultSubscribeAuthModes": _KEY_MODE,
    }
    if log_config:
        config["logConfig"] = log_config
    return config


def _publish(ctx, host: str, api_key: str, channel: str, events: list[str]):
    """POST one publish batch to the Event API's HTTP endpoint: (status, body, x-amzn-RequestId)."""
    base, route_headers = ctx.endpoint_route(host)
    req = urllib.request.Request(
        base.rstrip("/") + "/event",
        data=json.dumps({"channel": channel, "events": events}).encode(),
        method="POST",
        headers={"content-type": "application/json", "x-api-key": api_key, **route_headers},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            status, raw, headers = resp.status, resp.read(), resp.headers
    except urllib.error.HTTPError as exc:
        status, raw, headers = exc.code, exc.read(), exc.headers
    return status, json.loads(raw or b"{}"), headers.get("x-amzn-RequestId", "")


def _publish_once_served(ctx, host: str, api_key: str, channel: str, events: list[str]):
    """Publish, waiting while a just-created API's endpoint does not know it yet (HTTP 404)."""
    deadline = time.monotonic() + min(90.0, max(10.0, (ctx.time_left() or 300) - 120))
    while True:
        status, body, request_id = _publish(ctx, host, api_key, channel, events)
        unknown = status == 404 and body == {"errors": [
            {"errorType": "ResourceNotFoundException", "message": "Unable to find the Api."}]}
        if not unknown or time.monotonic() > deadline:
            return status, body, request_id
        time.sleep(2)


def _messages(logs, group: str, needle: str) -> list[dict]:
    """Every log event of ``group`` containing ``needle``, with its stream; [] while it is absent."""
    found = []
    try:
        for page in logs.get_paginator("filter_log_events").paginate(
                logGroupName=group, filterPattern=f'"{needle}"'):
            found.extend(page["events"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return found


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:metrics",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """With logLevel ALL and a logging role granting writes to exactly /aws/appsync/apis/{apiId},
    an HTTP publish is logged in that group, under the response's x-amzn-RequestId, in a listed stream.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/event-api-monitoring.html
    """
    appsync = ctx.client("appsync")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-xsvc-evlog-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    # LIFO: the role goes last, after the API and the group it writes are gone.
    ctx.on_cleanup(_teardown(lambda n=role_name: _delete_role(iam, n), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-evlog-")[:50]
    api = appsync.create_api(name=name, eventConfig=_event_config(None),
                             tags={"sim2real": CHECK})["api"]
    api_id = api["apiId"]
    group = f"/aws/appsync/apis/{api_id}"
    ctx.on_cleanup(lambda g=group: _reap_log_group(logs, g))
    ctx.on_cleanup(_teardown(lambda a=api_id: appsync.delete_api(apiId=a), "NotFoundException"))

    group_arn = (f"arn:{role_arn.split(':')[1]}:logs:{ctx.region}:{ctx.account}"
                 f":log-group:{group}")
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="this-api-logs",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                      "logs:PutLogEvents"],
                           "Resource": [group_arn, f"{group_arn}:*"]}],
        }),
    )

    namespace = "orders"
    appsync.create_channel_namespace(apiId=api_id, name=namespace)
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    log_config = {"logLevel": "ALL", "cloudWatchLogsRoleArn": role_arn}
    stored = appsync.update_api(apiId=api_id, name=name,
                                eventConfig=_event_config(log_config))["api"]
    assert stored["eventConfig"].get("logConfig") == log_config, (
        f"UpdateApi stored logLevel {stored['eventConfig'].get('logConfig', {}).get('logLevel')!r}")
    read_back = appsync.get_api(apiId=api_id)["api"]["eventConfig"].get("logConfig")
    assert read_back == log_config, "GetApi does not return the logConfig UpdateApi stored"

    channel = f"/{namespace}/{ctx.unique_name('ch-')}"
    matched: list[dict] = []
    lines: list[str] = []
    request_id = ""
    for _attempt in range(4):
        marker = ctx.unique_name("evt-")
        status, body, request_id = _publish_once_served(ctx, api["dns"]["HTTP"], api_key, channel,
                                                        [json.dumps({"marker": marker})])
        assert status == 200 and body.get("failed") == [] and len(body.get("successful", [])) == 1, (
            f"publishing one event answered HTTP {status}: {body!r}")
        assert request_id, "the publish response carried no x-amzn-RequestId header"
        # The first publish after the role is created can precede IAM propagation.
        deadline = time.monotonic() + min(60.0, max(10.0, (ctx.time_left() or 300) - 120))
        while time.monotonic() < deadline:
            matched = _messages(logs, group, request_id)
            lines = [e["message"] for e in matched]
            if any(" Request Summary: " in m for m in lines):
                break
            time.sleep(2)
        if lines:
            break
    assert lines, f"no publish request was logged to {group} within four attempts"

    prefix = f"{request_id} "
    assert all(m.startswith(prefix) for m in lines), (
        f"{sum(not m.startswith(prefix) for m in lines)} logged line(s) do not begin with the "
        "publish response's x-amzn-RequestId")
    texts = [m[len(prefix):] for m in lines]
    begin = f"Begin Execution - Operation: Publish - Channel {channel}"
    assert begin in texts, f"no line reads {begin!r}; lines began {[t[:40] for t in texts]!r}"

    def summary(label: str) -> dict:
        found = [json.loads(t[len(label):]) for t in texts if t.startswith(label)]
        assert len(found) == 1, f"expected one {label!r} line, found {len(found)}"
        return found[0]

    request = summary("Request Summary: ")
    got = {k: request.get(k) for k in ("statusCode", "apiId", "requestId", "inEvents", "outEvents")}
    want = {"statusCode": 200, "apiId": api_id, "requestId": request_id,
            "inEvents": 1, "outEvents": 1}
    assert got == want, (
        f"Request Summary fields differ in {sorted(k for k in want if got[k] != want[k])!r}: "
        f"statusCode={got['statusCode']!r} inEvents={got['inEvents']!r} outEvents={got['outEvents']!r}")
    handler = summary("Handler Summary: ")
    assert (handler.get("logType"), handler.get("channel"), handler.get("errors")) == (
        "OnPublishHandler", channel, []), (
        f"Handler Summary was logType {handler.get('logType')!r} on channel "
        f"{'the published one' if handler.get('channel') == channel else handler.get('channel')!r} "
        f"with errors {handler.get('errors')!r}")

    names = [g["logGroupName"] for g in
             logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]]
    assert names == [group], f"log groups under the API's prefix are {names!r}, expected [{group!r}]"
    listed = {s["logStreamName"] for s in logs.describe_log_streams(logGroupName=group)["logStreams"]}
    holding = {e["logStreamName"] for e in matched}
    assert holding and holding <= listed, (
        f"{len(holding - listed)} of the {len(holding)} stream(s) holding the publish's lines "
        f"are missing from the {len(listed)} stream(s) DescribeLogStreams lists")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
