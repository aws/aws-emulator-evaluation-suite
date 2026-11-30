"""access-log-format-change-reshapes-later-records-only."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-log-format-change-reshapes-later-records-only"
GROUP = "access-logging"
SERVICES = ["apigatewayv2", "logs"]

_LABELS = {"sim2real": "access-log-format-change"}
_JSON_FORMAT = json.dumps({"rid": "$context.requestId", "path": "$context.path", "code": "$context.status"})
_TEXT_FORMAT = "$context.requestId $context.httpMethod $context.path $context.status"
# An HTTP API request id as AWS assigns it: fifteen URL-safe base64 characters and one "=".
_REQUEST_ID = re.compile(r"[A-Za-z0-9_-]{15}=")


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


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get_status(ctx, url: str) -> int:
    """Status of one unsigned GET; an HTTP error status is a result, not an exception."""
    try:
        with urllib.request.urlopen(url, timeout=15, context=_tls(ctx.http_verify)) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


def _records_for(logs, group: str, path: str) -> list:
    """Access records in ``group`` whose path is exactly ``path``: a dict per JSON record, the
    space-separated fields of any other."""
    found = []
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
        for event in page["events"]:
            try:
                record = json.loads(event["message"])
            except ValueError:
                fields = event["message"].split(" ")
                if len(fields) > 2 and fields[2] == path:
                    found.append(fields)
                continue
            if isinstance(record, dict) and record.get("path") == path:
                found.append(record)
    return found


def _drive(ctx, logs, group: str, url: str, path: str, done) -> list:
    """Request ``url`` until a record for ``path`` satisfying ``done`` lands; returns the records
    for ``path``."""
    # Deployments and log settings reach the edge asynchronously; one request every two seconds.
    deadline = time.monotonic() + 120
    statuses = []
    while True:
        statuses.append(_get_status(ctx, url))
        records = _records_for(logs, group, path)
        if any(done(record) for record in records):
            return records
        if time.monotonic() > deadline:
            raise AssertionError(f"no expected record for {path!r}: {records!r}; statuses {statuses!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Changing a live stage's access-log Format reshapes the records of later requests to the
    new template, while requests made before the change stay in the format they were made under.
    """
    agw = ctx.client("apigatewayv2")
    logs = ctx.client("logs")

    group = f"/sim2real/xsvc/{ctx.unique_name('apigw-reshape-')}"
    logs.create_log_group(logGroupName=group, tags=_LABELS)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"

    api = agw.create_api(Name=ctx.unique_name("sim2real-xsvc-reshape-"), ProtocolType="HTTP",
                         Tags=_LABELS)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    # Every request needs SigV4, so the unsigned probes below are answered 403 and still logged;
    # the integration, the API's own address, is never reached.
    target = agw.create_integration(
        ApiId=api_id, IntegrationType="HTTP_PROXY", IntegrationMethod="ANY",
        IntegrationUri=ctx.stage_url(api["ApiEndpoint"], "$default"), PayloadFormatVersion="1.0")
    agw.create_route(ApiId=api_id, RouteKey="$default", AuthorizationType="AWS_IAM",
                     Target=f"integrations/{target['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="$default", Tags=_LABELS,
                     AccessLogSettings={"DestinationArn": group_arn, "Format": _JSON_FORMAT})
    agw.create_deployment(ApiId=api_id, StageName="$default")
    base = ctx.stage_url(api["ApiEndpoint"], "$default")

    first = f"/before-{uuid.uuid4().hex[:12]}"
    # Requests to the first path stop here, before the format changes.
    before = _drive(ctx, logs, group, base + first, first,
                                lambda record: isinstance(record, dict))
    for record in before:
        assert isinstance(record, dict) and record["code"] == "403", (
            f"a record under the first format is {record!r}"
        )
        assert _REQUEST_ID.fullmatch(record["rid"]), (
            f"a record under the first format has no request id shaped like one: {record!r}"
        )

    agw.update_stage(ApiId=api_id, StageName="$default",
                     AccessLogSettings={"DestinationArn": group_arn, "Format": _TEXT_FORMAT})
    read = agw.get_stage(ApiId=api_id, StageName="$default")["AccessLogSettings"]
    assert read == {"DestinationArn": group_arn, "Format": _TEXT_FORMAT}, (
        f"GetStage holds {read!r} after the format change"
    )

    second = f"/after-{uuid.uuid4().hex[:12]}"
    after = _drive(ctx, logs, group, base + second, second,
                      lambda record: isinstance(record, list))
    for fields in (record for record in after if isinstance(record, list)):
        assert len(fields) == 4 and fields[1:] == ["GET", second, "403"], (
            f"a record under the new format is {' '.join(fields)!r}"
        )
        assert _REQUEST_ID.fullmatch(fields[0]), (
            f"a record under the new format does not start with a request id: {' '.join(fields)!r}"
        )

    # Records of the first path delivered late have landed by now; every one is still JSON.
    kept = _records_for(logs, group, first)
    reshaped = [record for record in kept if not isinstance(record, dict)]
    assert reshaped == [], f"requests made before the change were logged as {reshaped!r}"
    assert len(before) <= len(kept), (
        f"{len(kept)} records for the first path after the change, {len(before)} before it"
    )
    for record in kept:
        assert record["path"] == first and record["code"] == "403", (
            f"a record for the first path read after the change is {record!r}"
        )
        assert _REQUEST_ID.fullmatch(record["rid"]), (
            f"a record for the first path read after the change has no request id shaped like"
            f" one: {record!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
