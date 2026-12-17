"""otlp-traces-endpoint-rejects-an-api-key-whose-user-lacks-call-with-bearer-token."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "otlp-traces-endpoint-rejects-an-api-key-whose-user-lacks-call-with-bearer-token"
GROUP = "authorization"
SERVICES = ["iam", "xray"]

_ATTEMPTS = 10


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; a failure other than the resource's own not-found raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _tls(verify) -> ssl.SSLContext:
    if verify is False:
        tls = ssl.create_default_context()
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        return tls
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _grant(iam, user: str, actions: list[str], group_arn: str) -> None:
    """Set the user's one inline policy: ``actions`` on X-Ray plus writes to the log group."""
    iam.put_user_policy(UserName=user, PolicyName="traces", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": actions, "Resource": "*"},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"{group_arn}:*"}]}))


def _user_with_key(ctx, iam, label: str, actions: list[str], group_arn: str) -> tuple[dict, str]:
    """An IAM user granted ``actions``, and its X-Ray API key."""
    user = ctx.unique_name(f"sim2real-xsvc-otlp-{label}-")
    made = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    _grant(iam, user, actions, group_arn)
    ctx.on_cleanup(_teardown(lambda: iam.delete_user_policy(UserName=user, PolicyName="traces"),
                             "NoSuchEntity"))
    cred = iam.create_service_specific_credential(
        UserName=user, ServiceName="xray.amazonaws.com", CredentialAgeDays=1
    )["ServiceSpecificCredential"]
    cred_id = cred["ServiceSpecificCredentialId"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_service_specific_credential(
        UserName=user, ServiceSpecificCredentialId=cred_id), "NoSuchEntity"))
    return made, cred["ServiceCredentialSecret"]


def _rpc_message(raw: bytes) -> str:
    """The message (field 2) of a protobuf google.rpc.Status whose code field is absent."""
    assert raw[:1] == b"\x12", f"the refusal body is not a Status message field: {raw[:16]!r}"
    size, shift, pos = 0, 0, 1
    while True:
        byte = raw[pos]
        size |= (byte & 0x7F) << shift
        pos += 1
        shift += 7
        if not byte & 0x80:
            break
    assert pos + size == len(raw), f"the Status body holds more than its message: {len(raw)} bytes"
    return raw[pos:].decode()


def _spans(trace_hex: str, span_hex: str, service: str) -> bytes:
    end = time.time_ns()
    return json.dumps({"resourceSpans": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": service}}]},
        "scopeSpans": [{"scope": {"name": "sim2real-probe"}, "spans": [{
            "traceId": trace_hex, "spanId": span_hex, "name": "probe-op", "kind": 2,
            "startTimeUnixNano": str(end - 50_000_000), "endTimeUnixNano": str(end)}]}]}]}).encode()


def _post(ctx, url: str, key: str, group: str, stream: str, body: bytes) -> tuple[int, str, bytes]:
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {key}",
        "x-aws-log-group": group, "x-aws-log-stream": stream})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("Content-Type", ""), exc.read()


def _accepted(ctx, url, key, group, stream, body) -> bytes:
    """POST until the new key is honoured: IAM user, policy and key propagate with no readable signal."""
    status, text = 0, b""
    for attempt in range(_ATTEMPTS):
        status, _, text = _post(ctx, url, key, group, stream, body)
        if status == 200:
            return text
        if status >= 500:
            raise AssertionError(f"the endpoint answered server error {status}: {text[:200]!r}")
        time.sleep(min(2 ** attempt, 45))
    raise AssertionError(f"the permitted key was still refused after {_ATTEMPTS} attempts: "
                         f"{status} {text[:200]!r}")


def _logged_span(logs, group: str, stream: str, trace_hex: str) -> dict:
    deadline = time.monotonic() + 180
    while True:
        try:
            for page in logs.get_paginator("filter_log_events").paginate(
                    logGroupName=group, logStreamNames=[stream]):
                for ev in page["events"]:
                    doc = json.loads(ev["message"])
                    if trace_hex in json.dumps(doc):
                        return doc
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError("the accepted span never reached the log stream in 180s")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An X-Ray API key whose IAM user may PutTraceSegments but not CallWithBearerToken gets 403 from
    the OTLP traces endpoint and its span is never written; the same key works once the action is
    granted, and a twin user holding both actions has its span written to the named log group.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-opentelemetry-bearer-token.html
    """
    iam, logs = ctx.client("iam"), ctx.client("logs")
    url = ctx.service_url(f"https://xray.{ctx.region}.amazonaws.com") + "/v1/traces"

    group = ctx.unique_name("sim2real-xsvc-otlp-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    arns = [g["arn"] for page in logs.get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=group) for g in page["logGroups"] if g["logGroupName"] == group]
    assert len(arns) == 1, f"the new log group is listed {len(arns)} times"
    group_arn = arns[0].removesuffix(":*")

    both = ["xray:CallWithBearerToken", "xray:PutTraceSegments"]
    # The refused user's key is minted first, so the twin's later key being honoured bounds its settling.
    denied, denied_key = _user_with_key(ctx, iam, "nobearer", ["xray:PutTraceSegments"],
                                             group_arn)
    _, allowed_key = _user_with_key(ctx, iam, "ok", both, group_arn)

    ok_trace, ok_span = uuid.uuid4().hex, uuid.uuid4().hex[:16]
    accepted = _accepted(ctx, url, allowed_key, group, "allowed",
                         _spans(ok_trace, ok_span, "sim2real-allowed"))
    assert accepted == b"", f"the accepted POST answered a non-empty body {accepted[:200]!r}"
    logged = _logged_span(logs, group, "allowed", ok_trace)
    assert logged.get("name") == "probe-op", f"the written span is named {logged.get('name')!r}"

    no_trace = uuid.uuid4().hex
    status, _, raw = _post(ctx, url, denied_key, group, "denied",
                           _spans(no_trace, uuid.uuid4().hex[:16], "sim2real-denied"))
    assert status == 403, f"the key without CallWithBearerToken got HTTP {status}, expected 403"
    # The refused user's own ARN is normalised to a token, so the run-specific identity is not compared.
    got = _rpc_message(raw).replace(denied["Arn"], "<user-arn>")
    want = ("User: <user-arn> is not authorized to perform: xray:CallWithBearerToken because no "
            "identity-based policy allows the xray:CallWithBearerToken action")
    assert got == want, f"the 403 carries {got!r}, expected {want!r}"

    _grant(iam, denied["UserName"], both, group_arn)
    later_trace = uuid.uuid4().hex
    resumed = _accepted(ctx, url, denied_key, group, "denied",
                        _spans(later_trace, uuid.uuid4().hex[:16], "sim2real-denied"))
    assert resumed == b"", f"the re-granted key's POST answered {resumed[:200]!r}"
    later = _logged_span(logs, group, "denied", later_trace)
    assert later.get("name") == "probe-op", f"the re-granted span is named {later.get('name')!r}"
    stream_spans = [json.loads(e["message"]) for page in logs.get_paginator(
        "filter_log_events").paginate(logGroupName=group, logStreamNames=["denied"])
        for e in page["events"]]
    refused_written = [s for s in stream_spans if no_trace in json.dumps(s)]
    assert refused_written == [], f"{len(refused_written)} refused span(s) reached the log stream"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
