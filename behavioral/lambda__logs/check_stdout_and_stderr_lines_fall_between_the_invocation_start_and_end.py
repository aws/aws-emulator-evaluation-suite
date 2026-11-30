"""stdout-and-stderr-lines-fall-between-the-invocation-start-and-end."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stdout-and-stderr-lines-fall-between-the-invocation-start-and-end"
GROUP = "invocation-log-stream"
SERVICES = ["lambda", "logs"]

_HANDLER = """
import sys


def handler(event, context):
    print("stdout-line " + event["token"])
    sys.stderr.write("stderr-line " + event["token"] + "\\n")
    sys.stderr.flush()
    return {"request_id": context.aws_request_id, "stream": context.log_stream_name}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str, tag: str) -> None:
    """CreateFunction, retried while the new role is not yet assumable (IAM propagation)."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip_source()}, Timeout=30, MemorySize=128,
                Tags={"sim2real": tag},
            )
            return
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    "cannot be assumed" not in msg or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))


def _stream_events(logs, group: str, stream: str) -> list[str]:
    """Every message of one stream, oldest first, following forward tokens to the end."""
    out: list[str] = []
    token = None
    while True:
        kw = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            kw["nextToken"] = token
        page = logs.get_log_events(**kw)
        out.extend(e["message"] for e in page["events"])
        if page["nextForwardToken"] == token:
            return out
        token = page["nextForwardToken"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:metrics",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """A handler's stdout and stderr lines reach the invocation's own log stream between its START
    and END records, and the REPORT record closing it carries the invocation's duration and memory.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-oe-")
    role = ctx.unique_name("sim2real-xsvc-oe-role-")
    group = f"/aws/lambda/{fn}"

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_BASIC), "NoSuchEntity"
    ))
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))

    _create_function(lam, fn, role_arn, CHECK)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    token = ctx.unique_name("tok-")
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"token": token}).encode())
    assert "FunctionError" not in resp, f"handler failed: {resp['Payload'].read()!r}"
    body = json.loads(resp["Payload"].read())
    rid = body["request_id"]
    stream = body["stream"]
    assert rid == resp["ResponseMetadata"]["RequestId"], (
        "the request id the handler saw differs from the Invoke response's request id"
    )

    report_prefix = f"REPORT RequestId: {rid}"
    deadline = time.monotonic() + 120
    while True:
        try:
            events = _stream_events(logs, group, stream)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            events = []
        if any(m.startswith(report_prefix) for m in events):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no REPORT record for the invocation reached its stream in 120s; saw {events!r}"
            )
        time.sleep(3)

    def index_of(expected: str) -> int:
        hits = [i for i, m in enumerate(events) if m == expected]
        assert len(hits) == 1, f"expected exactly one {expected!r} in the stream, saw {events!r}"
        return hits[0]

    start = index_of(f"START RequestId: {rid} Version: $LATEST\n")
    out = index_of(f"stdout-line {token}\n")
    err = index_of(f"stderr-line {token}\n")
    end = index_of(f"END RequestId: {rid}\n")
    report = [i for i, m in enumerate(events) if m.startswith(report_prefix)]
    assert len(report) == 1, f"expected one REPORT record for the invocation, saw {events!r}"
    assert start < out < end and start < err < end, (
        f"handler output is not between START ({start}) and END ({end}): stdout at {out}, "
        f"stderr at {err}; events {events!r}"
    )
    assert end < report[0], f"REPORT at {report[0]} does not follow END at {end}: {events!r}"

    fields = {}
    for part in events[report[0]].strip().split("\t"):
        key, _, value = part.partition(": ")
        fields[key.strip()] = value.strip()
    for key, unit in (("Duration", " ms"), ("Billed Duration", " ms"), ("Max Memory Used", " MB")):
        assert fields.get(key, "").endswith(unit), (
            f"REPORT field {key!r} is {fields.get(key)!r}; record was {events[report[0]]!r}"
        )
    assert fields.get("Memory Size") == "128 MB", (
        f"REPORT Memory Size is {fields.get('Memory Size')!r}, expected the configured '128 MB'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
