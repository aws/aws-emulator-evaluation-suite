"""stream-scoped-role-delivers-output-and-report-to-precreated-group."""
from __future__ import annotations

import base64
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-scoped-role-delivers-output-and-report-to-precreated-group"
GROUP = "logs"
SERVICES = ["lambda", "logs"]

_SRC = """\
def handler(event, context):
    print("line-" + event["mark"])
    return {"done": event["mark"]}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_ROLE_ARN = re.compile(r"^arn:([a-z-]+):iam::\d{12}:role/sim2real-lgs-[0-9a-f]{12}$")
_REQ_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drain_group(logs, name: str, *, clean_reads: int = 3, budget_s: float = 120.0) -> None:
    """Delete the group until several reads in a row find it absent; a late flush can recreate it."""
    deadline = time.monotonic() + budget_s
    seen_absent = 0
    while seen_absent < clean_reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            seen_absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            seen_absent += 1
        if seen_absent < clean_reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SRC)
    return buf.getvalue()


def _purge_function(lam, name: str, budget_s: float = 60.0) -> None:
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{name} still readable {budget_s}s after its delete")
        time.sleep(2)


def _events(logs, group: str, pattern: str) -> list:
    out, token = [], None
    for _ in range(20):
        kw = {"logGroupName": group, "filterPattern": pattern}
        if token:
            kw["nextToken"] = token
        page = logs.filter_log_events(**kw)
        out.extend(page["events"])
        token = page.get("nextToken")
        if not token:
            break
    return out


def _streams(logs, group: str) -> set:
    names, token = set(), None
    for _ in range(20):
        kw = {"logGroupName": group}
        if token:
            kw["nextToken"] = token
        page = logs.describe_log_streams(**kw)
        names.update(s["logStreamName"] for s in page["logStreams"])
        token = page.get("nextToken")
        if not token:
            break
    return names


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A role granting only CreateLogStream and PutLogEvents on log-group:/aws/lambda/<fn>:*:*
    is enough: after Invoke the precreated group holds a stream with the handler's line and the
    REPORT line for that request.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    fn = ctx.unique_name("sim2real-lgs-")
    group = f"/aws/lambda/{fn}"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drain_group(logs, group))

    role = ctx.unique_name("sim2real-lgs-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    shape = _ROLE_ARN.match(role_arn)
    assert shape, f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    resource = f"arn:{shape.group(1)}:logs:{ctx.region}:{ctx.account}:log-group:{group}:*:*"
    iam.put_role_policy(
        RoleName=role, PolicyName="stream-writes",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": resource}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="stream-writes"), "NoSuchEntity"
    ))

    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": _zip_source()}, MemorySize=128, Timeout=15,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A new role is not assumable by Lambda until IAM propagates it.
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _purge_function(lam, fn))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    # Writes before the inline grant propagates are dropped, so each round invokes afresh and
    # waits for that round's lines; the first round that lands is graded.
    delivered = None
    for _ in range(5):
        mark = ctx.unique_name("m")
        resp = lam.invoke(FunctionName=fn, LogType="Tail",
                          Payload=json.dumps({"mark": mark}).encode())
        body = json.loads(resp["Payload"].read())
        assert resp["StatusCode"] == 200 and "FunctionError" not in resp, f"invoke failed: {body!r}"
        assert body == {"done": mark}, f"handler returned {body!r}"
        rid = resp["ResponseMetadata"]["RequestId"]
        assert _REQ_ID.match(rid), f"request id of unexpected shape: {rid!r}"
        tail = base64.b64decode(resp["LogResult"]).decode()
        assert f"line-{mark}" in tail.splitlines(), f"the tail lacks the handler line: {tail!r}"
        deadline = time.monotonic() + min(45.0, max(10.0, (ctx.time_left() or 300) / 6))
        while time.monotonic() < deadline:
            printed = _events(logs, group, f'"line-{mark}"')
            report = _events(logs, group, f'"REPORT RequestId: {rid}"')
            if printed and report:
                delivered = (mark, rid, printed, report)
                break
            time.sleep(2)
        if delivered:
            break
    assert delivered, f"no invocation's lines reached {group} through the stream-scoped grant"

    mark, rid, printed, report = delivered
    assert [e["message"] for e in printed] == [f"line-{mark}\n"], (
        f"handler line events {[e['message'] for e in printed]!r}"
    )
    assert len(report) == 1 and report[0]["message"].startswith(f"REPORT RequestId: {rid}\t"), (
        f"REPORT events {[e['message'] for e in report]!r}"
    )
    streams = _streams(logs, group)
    assert printed[0]["logStreamName"] in streams and report[0]["logStreamName"] in streams, (
        f"events came from streams {printed[0]['logStreamName']!r}, {report[0]['logStreamName']!r}"
        f" that DescribeLogStreams does not list ({len(streams)} listed)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
