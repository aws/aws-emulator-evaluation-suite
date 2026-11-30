"""update-stage-access-log-format-without-a-request-id-is-rejected."""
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

CHECK = "update-stage-access-log-format-without-a-request-id-is-rejected"
GROUP = "access-logging"
SERVICES = ["apigatewayv2", "logs"]

_LABELS = {"sim2real": "access-log-format-request-id"}
_WITHOUT_ID = json.dumps({"path": "$context.path", "code": "$context.status"})
_WITH_ID = json.dumps({"path": "$context.path", "code": "$context.status", "rid": "$context.requestId"})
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected UpdateStage to be refused, but it returned {result!r}")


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


def _records_with_path(logs, group: str, path: str) -> list[dict]:
    """Every JSON access record in ``group`` whose path is ``path``."""
    found = []
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
        for event in page["events"]:
            try:
                record = json.loads(event["message"])
            except ValueError:
                found.append({"unparsed": event["message"]})
                continue
            if record.get("path") == path:
                found.append(record)
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An access-log format that omits $context.requestId is refused and nothing is stored; the
    same format with the request id added is accepted and shapes the records the stage writes.
    """
    agw = ctx.client("apigatewayv2")
    logs = ctx.client("logs")

    group = f"/sim2real/xsvc/{ctx.unique_name('apigw-fmt-')}"
    logs.create_log_group(logGroupName=group, tags=_LABELS)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"

    api = agw.create_api(Name=ctx.unique_name("sim2real-xsvc-fmt-"), ProtocolType="HTTP",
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
    agw.create_stage(ApiId=api_id, StageName="$default", Tags=_LABELS)
    agw.create_deployment(ApiId=api_id, StageName="$default")

    code, message = _refusal(lambda: agw.update_stage(
        ApiId=api_id, StageName="$default",
        AccessLogSettings={"DestinationArn": group_arn, "Format": _WITHOUT_ID}))
    want = ("The following errors are found in Access Log Format: Access Log format must include"
            f" either $context.requestId or $context.extendedRequestId : '{_WITHOUT_ID}'")
    assert (code, message) == ("BadRequestException", want), (
        f"a format without $context.requestId gave {(code, message)!r}"
    )
    stored = agw.get_stage(ApiId=api_id, StageName="$default").get("AccessLogSettings")
    assert not stored, f"the refused format was still stored on the stage: {stored!r}"

    updated = agw.update_stage(ApiId=api_id, StageName="$default",
                               AccessLogSettings={"DestinationArn": group_arn, "Format": _WITH_ID})
    assert updated["AccessLogSettings"]["Format"] == _WITH_ID, (
        f"UpdateStage echoed {updated['AccessLogSettings']!r}, not the format sent"
    )
    read = agw.get_stage(ApiId=api_id, StageName="$default")["AccessLogSettings"]
    assert read == {"DestinationArn": group_arn, "Format": _WITH_ID}, (
        f"GetStage holds {read!r}, not the accepted settings"
    )

    path = f"/probe-{uuid.uuid4().hex[:12]}"
    url = ctx.stage_url(api["ApiEndpoint"], "$default") + path
    # The deployment and the new log settings reach the edge asynchronously: keep requesting until
    # a record for this path lands, at most one request every two seconds.
    deadline = time.monotonic() + 120
    statuses = []
    while True:
        statuses.append(_get_status(ctx, url))
        records = _records_with_path(logs, group, path)
        if records or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert records, f"no access record for {path!r} reached the log group; statuses {statuses!r}"
    assert statuses[-1] == 403, f"unsigned requests were answered {statuses!r}, last not 403"
    for record in records:
        assert record.get("code") == "403", f"an access record for {path!r} is {record!r}"
        assert set(record) == {"path", "code", "rid"}, (
            f"an access record does not follow the accepted format: {record!r}"
        )
        assert _REQUEST_ID.fullmatch(record["rid"]), (
            f"an access record's request id is not shaped like one: {record!r}"
        )
    rids = [record["rid"] for record in records]
    assert len(set(rids)) == len(rids), f"{len(rids)} records share request ids: {records!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
