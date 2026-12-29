"""response-stream-latest-published-qualifier-on-standard-function-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-stream-latest-published-qualifier-on-standard-function-rejected"
GROUP = "qualifiers"
SERVICES = ["lambda"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 5, interval_s: float = 3.0,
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refused call; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it answered {result!r}")


def _package(label: str) -> bytes:
    """A handler that logs the caller's mark and answers with its label and executed version."""
    source = (
        "def main(event, context):\n"
        "    print('seen mark=' + str(event.get('mark')) + ' as ' + context.function_version)\n"
        f"    return {{'label': {label!r}, 'version': context.function_version}}\n"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("entry.py", source)
    return buf.getvalue()


def _await_ready(lam, fn: str, budget_s: float = 180.0) -> None:
    """Poll until the function is Active and its last update Successful."""
    deadline = time.monotonic() + budget_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        state, update = cfg.get("State"), cfg.get("LastUpdateStatus")
        if state == "Active" and update in (None, "Successful"):
            return
        if state == "Failed" or update == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"function never became ready: State={state!r} Update={update!r}")
        time.sleep(2.0)



def _marked(logs, group: str, mark: str) -> list:
    """The log lines the handler wrote for ``mark``; none while the group does not exist."""
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"seen mark={mark} "')
        events = [e for page in pages for e in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return [e["message"].strip() for e in events]


def _latency(observe, start: float, budget_s: float = 120.0) -> tuple[float, list]:
    """Seconds from ``start`` until ``observe()`` first sees something, and what it saw."""
    while True:
        seen = observe()
        if seen:
            return time.monotonic() - start, seen
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the control invoke logged nothing in {budget_s}s")
        time.sleep(1.0)


def _absent_for(observe, latency_s: float) -> list:
    window = max(10.0, 3.0 * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1.0)


def _stream(lam, name: str, qualifier: str, mark: str) -> dict:
    """Read one response-stream invoke to its end and decode the streamed payload."""
    resp = lam.invoke_with_response_stream(FunctionName=name, Qualifier=qualifier,
                                           Payload=json.dumps({"mark": mark}).encode())
    assert resp["StatusCode"] == 200, f"stream invoke of {qualifier!r} answered {resp['StatusCode']!r}"
    body, complete = b"", None
    for event in resp["EventStream"]:
        if "PayloadChunk" in event:
            body += event["PayloadChunk"]["Payload"]
        if "InvokeComplete" in event:
            complete = event["InvokeComplete"]
    assert complete is not None and not complete.get("ErrorCode"), (
        f"stream invoke of {qualifier!r} completed with {complete!r}"
    )
    return json.loads(body)


def _deploy(ctx, iam, lam, logs, prefix: str) -> tuple[str, str, str]:
    """A function whose version 1 runs label first and whose $LATEST runs label second."""
    role = ctx.unique_name(prefix)
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_BASIC),
                             "NoSuchEntity"))
    fn = ctx.unique_name(prefix + "fn-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    pause = 2.0
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="entry.main", Role=role_arn,
                Code={"ZipFile": _package("first")}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is refused until it reaches Lambda; retry with backoff.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    arn = created["FunctionArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(fn)}", arn
    ), (
        f"CreateFunction returned an ARN of {len(arn)} chars not naming the function"
    )
    _await_ready(lam, fn)
    version = lam.publish_version(FunctionName=fn)["Version"]
    assert version == "1", f"the first published version was {version!r}"
    lam.update_function_code(FunctionName=fn, ZipFile=_package("second"))
    _await_ready(lam, fn)
    return fn, arn, group


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a function with no capacity provider, InvokeWithResponseStream with Qualifier
    $LATEST.PUBLISHED is refused as a missing function before any handler runs, while version 1
    and $LATEST both stream their own code's answer.
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    fn, arn, group = _deploy(ctx, iam, lam, logs, "sim2real-behav-slp-")

    sent = time.monotonic()
    control = ctx.unique_name("ctl")
    pinned = _stream(lam, fn, "1", control)
    assert pinned == {"label": "first", "version": "1"}, f"version 1 streamed {pinned!r}"
    latest = _stream(lam, fn, "$LATEST", control)
    assert latest == {"label": "second", "version": "$LATEST"}, f"$LATEST streamed {latest!r}"

    refused_mark = ctx.unique_name("ref")
    got = _refusal(lambda: lam.invoke_with_response_stream(
        FunctionName=fn, Qualifier="$LATEST.PUBLISHED",
        Payload=json.dumps({"mark": refused_mark}).encode()))
    assert got == ("ResourceNotFoundException", f"Function not found: {arn}:$LATEST.PUBLISHED"), (
        f"a response-stream invoke of $LATEST.PUBLISHED was answered {got!r}"
    )

    want = {f"seen mark={control} as 1", f"seen mark={control} as $LATEST"}
    latency, _ = _latency(lambda: want <= set(_marked(logs, group, control)), sent)
    leaked = _absent_for(lambda: _marked(logs, group, refused_mark), latency)
    assert leaked == [], f"the refused stream invoke ran the handler anyway: {leaked!r}"

    versions = sorted(v["Version"] for page in lam.get_paginator("list_versions_by_function")
                      .paginate(FunctionName=fn) for v in page["Versions"])
    assert versions == ["$LATEST", "1"], f"after the refusal the function lists {versions!r}"
    last = ctx.unique_name("end")
    again = _stream(lam, fn, "1", last)
    assert again == {"label": "first", "version": "1"}, f"version 1 then streamed {again!r}"
    # Wait for the last invoke's log line so no buffered log lands after teardown.
    _latency(lambda: _marked(logs, group, last), time.monotonic())


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
