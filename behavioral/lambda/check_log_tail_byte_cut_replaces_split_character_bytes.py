"""log-tail-byte-cut-replaces-split-character-bytes."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-tail-byte-cut-replaces-split-character-bytes"
GROUP = "log-tail"
SERVICES = ["lambda"]

_TAIL_BYTES = 4096
_EURO = "€"
_RUN = 2000  # 6000 bytes of three-byte characters, longer than the whole tail
_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_SOURCE = """\
def handler(event, context):
    print(event["run"] + "|" + "a" * event["pad"] + event["tag"])
    return {"tag": event["tag"]}
"""


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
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


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-tailcut-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.detach_role_policy(RoleName=n, PolicyArn=_BASIC_POLICY), "NoSuchEntity"
    ))
    return arn


def _deploy(ctx, lam, logs, role_arn: str) -> str:
    """Create the function, retrying only while the new role is not yet assumable by Lambda."""
    fn = ctx.unique_name("sim2real-tailcut-")
    ctx.on_cleanup(lambda f=fn: _reap_log_group(logs, f"/aws/lambda/{f}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package(_SOURCE)}, MemorySize=128, Timeout=15,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    return fn


def _reported(logs, fn: str, rids: set) -> set:
    """The request ids among ``rids`` whose REPORT line has reached the function's log group."""
    found: set = set()
    token = None
    while True:
        kwargs = {"logGroupName": f"/aws/lambda/{fn}", "filterPattern": '"REPORT RequestId"'}
        if token:
            kwargs["nextToken"] = token
        try:
            page = logs.filter_log_events(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return found
            raise
        found.update(r for r in rids for ev in page["events"]
                     if ev["message"].startswith(f"REPORT RequestId: {r}\t"))
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """LogResult holds the log's last 4096 bytes; when that cut splits a multi-byte character, each
    orphaned byte reads as U+FFFD, so the tail stays valid UTF-8 and its other bytes are exact.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = _deploy(ctx, lam, logs, _execution_role(ctx, ctx.client("iam")))
    euro = _EURO.encode("utf-8")
    marker = "\ufffd".encode("utf-8")

    rids: set = set()
    for pad in (0, 1, 2):
        tag = ctx.unique_name("T")
        event = {"run": _EURO * _RUN, "pad": pad, "tag": tag}
        resp = lam.invoke(FunctionName=fn, LogType="Tail", Payload=json.dumps(event).encode())
        body = json.loads(resp["Payload"].read())
        assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
            f"invoke with pad {pad} answered {resp['StatusCode']!r} / {resp.get('FunctionError')!r}"
        )
        assert body == {"tag": tag}, f"handler returned {body!r}, expected tag {tag!r}"
        raw = base64.b64decode(resp["LogResult"])
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AssertionError(f"the tail is not valid UTF-8 ({exc}); it starts {raw[:12]!r}")

        line_end = ("|" + "a" * pad + tag + "\n").encode()
        split = raw.find(line_end)
        assert split > 0, f"the tail does not hold the handler's line ending {line_end!r}"
        head, after = raw[:split], raw[split:]
        orphans = 0
        while head[3 * orphans:3 * orphans + 3] == marker:
            orphans += 1
        whole = head[3 * orphans:]
        assert whole == euro * (len(whole) // 3), (
            f"after {orphans} replacement mark(s) the tail is not whole printed characters; it "
            f"starts {whole[:12]!r}"
        )
        # Bytes of the log the 4096-byte cut kept before the first whole character.
        expected_orphans = (_TAIL_BYTES - len(after)) % 3
        assert orphans == expected_orphans, (
            f"a cut leaving {expected_orphans} byte(s) of a split character showed {orphans} "
            f"replacement mark(s); the tail starts {head[:12]!r}"
        )
        assert orphans + len(whole) + len(after) == _TAIL_BYTES, (
            f"the tail covers {orphans + len(whole) + len(after)} bytes of the log, expected "
            f"{_TAIL_BYTES}"
        )
        trailer = after[len(line_end):].decode("utf-8")
        rid = resp["ResponseMetadata"]["RequestId"]
        rids.add(rid)
        assert trailer.startswith(f"END RequestId: {rid}\n"), (
            f"the line is not followed by this request's END line: {trailer[:120]!r}"
        )
        assert trailer.splitlines()[-1].startswith(f"REPORT RequestId: {rid}\t"), (
            f"the tail does not end with this request's REPORT line: {trailer[-200:]!r}"
        )

    # The streamed log the tail was cut from reaches CloudWatch Logs as well, and waiting for it
    # lets the group's teardown run after the last flush.
    left = ctx.time_left()
    budget = 150.0 if left is None else max(20.0, min(150.0, left - 90.0))
    start = time.monotonic()
    seen: set = set()
    while seen != rids:
        seen = _reported(logs, fn, rids)
        if seen != rids and time.monotonic() - start > budget:
            raise AssertionError(f"{len(rids - seen)} of 3 REPORT lines never reached the log group")
        if seen != rids:
            time.sleep(1.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
