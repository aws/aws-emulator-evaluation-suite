"""async-invocation-withholds-handler-error-from-the-response."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "async-invocation-withholds-handler-error-from-the-response"
GROUP = "invocation-mode"
SERVICES = ['lambda', 'logs']

_TAGS = {"sim2real:managed": "true", "sim2real": "lambda-async-error-withheld"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]
_SFN_TAGLIST = [{"key": k, "value": v} for k, v in _TAGS.items()]

#: The failing handler's message, asserted byte-exactly in the response and the logs.
_FAIL_MESSAGE = "sim2real: required field 'targetBucket' is absent from the configuration"

#: Inline handlers, so no deployment asset or bucket is involved.
_FAIL_SRC = (
    "def handler(event, context):\n"
    "    raise RuntimeError(%r)\n" % (_FAIL_MESSAGE,)
)
_OK_SRC = (
    "def handler(event, context):\n"
    "    return {'ok': True, 'echo': event}\n"
)


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=1.0, description="condition"):
    """Bounded poll on an observable condition; raises on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _zip_handler(src: str) -> bytes:
    """One-file deployment package built in memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("handler.py", src)
    return buf.getvalue()


def _make_role(ctx, iam, service, statements):
    name = ctx.unique_name("sim2real-scn-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=_TAGLIST,
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": statements}))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"))
    return arn


_FN_CREATE_TIMEOUT_S = 240


def _create_function(ctx, lam, src, role_arn, *, log_group=None):
    """Create an inline-source function, optionally with a declared log group, retrying while the
    new role is not yet assumable (InvalidParameterValueException)."""
    name = ctx.unique_name("sim2real-scn-fn-")
    kwargs = dict(FunctionName=name, Runtime="python3.12", Role=role_arn,
                  Handler="handler.handler", Code={"ZipFile": _zip_handler(src)},
                  Timeout=20, Tags=_TAGS)
    if log_group is not None:
        kwargs["LoggingConfig"] = {"LogFormat": "Text", "LogGroup": log_group}
    deadline = time.monotonic() + _FN_CREATE_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        try:
            lam.create_function(**kwargs)
            # on_cleanup is LIFO: registering the group's reap first deletes the function before
            # the group, the only order in which the group can stay deleted.
            ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{name}"))
            ctx.on_cleanup(lambda: lam.delete_function(FunctionName=name))
            lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
            return name
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "InvalidParameterValueException":
                raise
            last = exc.response.get("Error", {})
            time.sleep(5.0)
    raise AssertionError(
        f"no Lambda became creatable within {_FN_CREATE_TIMEOUT_S}s; last error {last!r}"
    )


def _reap_log_group(ctx, name: str, *, rounds: int = 4) -> int:
    """Delete a log group and poll for its reappearance; returns 0 when it stayed gone.

    Buffered log delivery from a finished invocation can recreate the group after one delete.
    """
    logs = ctx.client("logs")
    for _ in range(rounds):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                raise RuntimeError(f"could not delete log group {name}: {exc}") from exc
        time.sleep(2.0)
        for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
            if any(g["logGroupName"] == name for g in page.get("logGroups") or []):
                break
        else:
            return 0
    raise RuntimeError(f"log group {name} kept reappearing after {rounds} delete rounds")


def _group_exists(logs_client, name: str) -> bool:
    """Exact-name existence, paginated: a prefix query is not an existence test."""
    for page in logs_client.get_paginator("describe_log_groups").paginate(
            logGroupNamePrefix=name):
        for group in page.get("logGroups") or []:
            if group["logGroupName"] == name:
                return True
    return False


def _streams(logs_client, name: str) -> list[str]:
    try:
        return [s["logStreamName"]
                for page in logs_client.get_paginator("describe_log_streams").paginate(
                    logGroupName=name)
                for s in page.get("logStreams") or []]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
            return []
        raise


def _find(logs_client, group: str, pattern: str) -> list[dict]:
    try:
        return logs_client.filter_log_events(logGroupName=group,
                                             filterPattern=pattern).get("events") or []
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
            return []
        raise


@tags('axis:negative-delivery', 'concern:negative-classes', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """An Event invocation of a raising handler returns 202 with no FunctionError and an empty
    payload, yet the failure reaches CloudWatch Logs; RequestResponse reports it in-band.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    cwl = ctx.client("logs")

    role = _make_role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": "*"}])
    name = _create_function(ctx, lam, _FAIL_SRC, role)
    group = f"/aws/lambda/{name}"

    # The synchronous route reports the failure in-band, with the structured payload.
    sync = lam.invoke(FunctionName=name, Payload=b'{"executionType": "scheduled"}')
    assert sync["StatusCode"] == 200, (
        f"a synchronous invoke of a raising handler still answers HTTP 200, got "
        f"{sync['StatusCode']!r}"
    )
    assert sync["FunctionError"] == "Unhandled", (
        f"the synchronous route must report FunctionError Unhandled, got "
        f"{sync.get('FunctionError')!r}"
    )
    payload = json.loads(sync["Payload"].read())
    assert payload["errorType"] == "RuntimeError", (
        f"the synchronous payload carries the structured error, got {payload!r}"
    )
    assert payload["errorMessage"] == _FAIL_MESSAGE, (
        f"the handler's message must survive the invoke response, got {payload!r}"
    )

    # Wait for the synchronous failure to land, so the async round is measured against a known
    # baseline count rather than an empty group.
    before = _poll_until(lambda: _find(cwl, group, "RuntimeError"), bool, timeout_s=180.0,
                         interval_s=4.0,
                         description=f"{group} received the synchronous failure")
    baseline = len(before)
    assert baseline >= 1, (
        f"the synchronous failure must be readable in {group!r} before the async round opens the "
        f"absence window; found {baseline} matching events"
    )

    # The asynchronous route withholds it.
    async_resp = lam.invoke(FunctionName=name, InvocationType="Event",
                            Payload=b'{"executionType": "scheduled"}')
    assert async_resp["StatusCode"] == 202, (
        f"an Event invocation is accepted with 202, got {async_resp['StatusCode']!r}"
    )
    assert "FunctionError" not in async_resp, (
        f"an Event invocation must NOT report FunctionError — the caller cannot know the handler "
        f"raised; got {async_resp.get('FunctionError')!r}"
    )
    assert async_resp["Payload"].read() == b"", (
        f"an Event invocation returns an empty payload, got a non-empty body"
    )

    # ... and the failure DID happen: the log group gains another traceback.
    after = _poll_until(lambda: _find(cwl, group, "RuntimeError"),
                        lambda evs: len(evs) > baseline, timeout_s=240.0, interval_s=5.0,
                        description=f"{group} gained a second traceback from the async invocation")
    assert len(after) > baseline, (
        f"the asynchronous invocation's failure must still reach the logs: {group!r} held "
        f"{baseline} matching events before and {len(after)} after, so the async invoke either "
        f"never ran or its error was discarded"
    )
    assert any(_FAIL_MESSAGE in e["message"] for e in after), (
        f"the logged async failure must be the same handler error, got "
        f"{[e['message'][:120] for e in after]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
