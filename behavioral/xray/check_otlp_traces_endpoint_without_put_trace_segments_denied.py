"""otlp-traces-endpoint-without-put-trace-segments-denied."""
from __future__ import annotations

import json
import secrets
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "otlp-traces-endpoint-without-put-trace-segments-denied"
GROUP = "otlp-authorization"
SERVICES = ["xray"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _policy(log_group_arn: str, *, send: bool) -> str:
    statements = [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
        "Resource": [log_group_arn, f"{log_group_arn}:*"],
    }]
    # GetSamplingRules lets the check see when X-Ray accepts the new key; it grants no sending.
    statements.append({"Effect": "Allow", "Action": "xray:GetSamplingRules", "Resource": "*"})
    if send:
        statements.append({"Effect": "Allow", "Action": "xray:PutTraceSegments", "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _varint(buf: bytes, pos: int) -> tuple[int, int]:
    value, shift = 0, 0
    while True:
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7


def _status_message(body: bytes) -> str:
    """The ``message`` (field 2) of the protobuf Status an OTLP endpoint answers a refusal with."""
    pos = 0
    while pos < len(body):
        key, pos = _varint(body, pos)
        field, wire = key >> 3, key & 7
        if wire == 0:
            _, pos = _varint(body, pos)
        elif wire == 2:
            size, pos = _varint(body, pos)
            if field == 2:
                return body[pos:pos + size].decode()
            pos += size
        else:
            break
    raise AssertionError(f"no Status message field in the refusal body {body[:200]!r}")


def _span_payload(service: str) -> tuple[str, bytes]:
    """A one-span OTLP JSON body; the trace id leads with the current epoch seconds."""
    now_ns = time.time_ns()
    trace_id = f"{now_ns // 1_000_000_000:08x}{secrets.token_hex(12)}"
    body = {"resourceSpans": [{
        "resource": {"attributes": [
            {"key": "service.name", "value": {"stringValue": service}},
        ]},
        "scopeSpans": [{
            "scope": {"name": "checkout"},
            "spans": [{
                "traceId": trace_id,
                "spanId": secrets.token_hex(8),
                "name": "GET /cart",
                "kind": 2,
                "startTimeUnixNano": str(now_ns - 5_000_000),
                "endTimeUnixNano": str(now_ns),
            }],
        }],
    }]}
    return trace_id, json.dumps(body).encode()


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The OTLP traces endpoint is authorized as xray:PutTraceSegments: a signer allowed only to
    write the log group gets 403 and its span is not stored, while a signer granted it stores one.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-opentelemetry-bearer-token.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-Transaction-Search-custom-log-group.html
    """
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-otlp-spans-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    url = ctx.service_url(f"https://xray.{ctx.region}.amazonaws.com") + "/v1/traces"

    def signer(prefix: str, *, send: bool) -> tuple[str, dict]:
        user = ctx.unique_name(prefix)
        arn = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])[
            "User"]["Arn"]
        ctx.on_cleanup(_teardown(lambda u=user: iam.delete_user(UserName=u), "NoSuchEntity"))
        iam.put_user_policy(UserName=user, PolicyName="spans",
                            PolicyDocument=_policy(group_arn, send=send))
        ctx.on_cleanup(_teardown(
            lambda u=user: iam.delete_user_policy(UserName=u, PolicyName="spans"), "NoSuchEntity"
        ))
        key = iam.create_access_key(UserName=user)["AccessKey"]
        ctx.on_cleanup(_teardown(
            lambda u=user, k=key["AccessKeyId"]: iam.delete_access_key(UserName=u, AccessKeyId=k),
            "NoSuchEntity",
        ))
        return arn, {"aws_access_key_id": key["AccessKeyId"],
                     "aws_secret_access_key": key["SecretAccessKey"]}

    def send(creds: dict) -> tuple[str, int, bytes]:
        trace_id, body = _span_payload(group)
        req = AWSRequest(method="POST", url=url, data=body, headers={
            "Content-Type": "application/json",
            "x-aws-log-group": group,
            "x-aws-log-stream": "spans",
        })
        key = Credentials(creds["aws_access_key_id"], creds["aws_secret_access_key"])
        SigV4Auth(key, "xray", ctx.region).add_auth(req)
        # The guide has callers retry a 503 with backoff; three attempts, as an SDK would.
        for attempt in range(3):
            resp = requests.post(url, data=body, headers=dict(req.headers), timeout=30,
                                 verify=ctx.http_verify)
            if resp.status_code != 503 or attempt == 2:
                return trace_id, resp.status_code, resp.content
            time.sleep(2 ** attempt)
        raise AssertionError("unreachable")

    def key_ready(creds: dict) -> None:
        """Wait until X-Ray and CloudWatch Logs both accept the new key."""
        own_logs = ctx.client("logs", creds=creds)
        own_xray = ctx.client("xray", creds=creds)
        delay = 1.0
        for attempt in range(10):
            try:
                own_xray.get_sampling_rules()
                own_logs.describe_log_streams(logGroupName=group)
                return
            except ClientError as exc:
                if attempt == 9 or exc.response["Error"]["Code"] not in (
                        "AccessDeniedException", "UnrecognizedClientException",
                        "InvalidSignatureException"):
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)

    def stored_text() -> str:
        out = []
        kwargs = {"logGroupName": group}
        while True:
            page = logs.filter_log_events(**kwargs)
            out.extend(e["message"] for e in page["events"])
            if not page.get("nextToken"):
                return "\n".join(out)
            kwargs["nextToken"] = page["nextToken"]

    def wait_stored(trace_id: str) -> None:
        tail = trace_id[8:]
        _budget_s = min(120.0, max(10.0, (ctx.time_left() or 900.0) - 60.0))
        deadline = time.monotonic() + _budget_s
        while time.monotonic() < deadline:
            if tail in stored_text():
                return
            time.sleep(2)
        raise AssertionError(f"the accepted span's trace id never reached log group {group!r}")

    _, sender = signer("sim2real-otlp-ok-", send=True)
    blocked_arn, blocked = signer("sim2real-otlp-no-", send=False)
    key_ready(sender)
    key_ready(blocked)

    control_id, status, text = send(sender)
    assert status == 200, f"the signer granted xray:PutTraceSegments got {(status, text)!r}"
    wait_stored(control_id)

    denied_id, status, text = send(blocked)
    expected = (
        f"User: {blocked_arn} is not authorized to perform: xray:PutTraceSegments because no "
        "identity-based policy allows the xray:PutTraceSegments action"
    )
    got = (status, _status_message(text))
    assert got == (403, expected), f"a signer without xray:PutTraceSegments got {got!r}"

    second_id, status, text = send(sender)
    assert status == 200, f"the granted signer's second span got {(status, text)!r}"
    wait_stored(second_id)
    assert denied_id[8:] not in stored_text(), (
        "the span refused with 403 was stored in the log group anyway"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
