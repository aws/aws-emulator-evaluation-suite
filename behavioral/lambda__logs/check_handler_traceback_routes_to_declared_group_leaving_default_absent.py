"""handler-traceback-routes-to-declared-group-leaving-default-absent."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "handler-traceback-routes-to-declared-group-leaving-default-absent"
GROUP = "environment-fidelity"
SERVICES = ['lambda', 'logs']

_TAGS = {"sim2real:managed": "true", "sim2real": "lambda-declared-log-group-routing"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]

#: The failing handler's message, asserted to survive byte-exact into whichever log group the
#: traceback actually reaches.
_FAIL_MESSAGE = "sim2real: required field 'targetBucket' is absent from the configuration"

#: An inline handler, so no deployment asset and no bootstrap bucket is involved.
_FAIL_SRC = (
    "def handler(event, context):\n"
    "    raise RuntimeError(%r)\n" % (_FAIL_MESSAGE,)
)


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=1.0, description="condition"):
    """Bounded poll on an OBSERVABLE condition — never a fixed sleep standing in for a wait."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _zip_handler(src: str) -> bytes:
    """One-file deployment package built in memory — no host tooling, no CDK asset."""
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
    """Create an inline-source function, optionally with a DECLARED log group override.

    The bounded retry is the wait a carve does not inherit from CloudFormation: `create_function`
    right after `create_role` fails `InvalidParameterValueException: The role defined for the
    function cannot be assumed by Lambda`.
    """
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
            # ORDER IS LOAD-BEARING. on_cleanup is LIFO, so the group's reap is registered FIRST and
            # pops LAST: the function is deleted before the group, which is the only ordering under
            # which the group can stay deleted.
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
    """Delete a log group and poll for its REAPPEARANCE. Returns 0 when it stayed gone.

    One `delete_log_group` is one ROUND, not a teardown: `delete_function` does not remove
    /aws/lambda/<fn>, and a stream buffered by an invocation that already returned can flush after
    the delete and RECREATE the group.
    """
    logs = ctx.client("logs")
    for _ in range(rounds):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                raise
        time.sleep(2.0)
        for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
            if any(g["logGroupName"] == name for g in page.get("logGroups") or []):
                break
        else:
            return 0
    raise AssertionError(f"log group {name} kept reappearing after {rounds} delete rounds")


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
    """A function with a declared log group writes its unhandled traceback there and the
    conventional `/aws/lambda/<name>` group is never created, while a sibling with no override
    creates and uses the convention group instead."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    cwl = ctx.client("logs")

    declared = ctx.unique_name("/sim2real/scn/declared-")
    cwl.create_log_group(logGroupName=declared, tags=_TAGS)
    ctx.on_cleanup(lambda: cwl.delete_log_group(logGroupName=declared))
    assert _streams(cwl, declared) == [], (
        f"the declared group must start empty, got {_streams(cwl, declared)!r}"
    )
    # Retention is a DECLARED value and "never expire" is the ABSENCE of the key, not 0.
    group = [g for page in cwl.get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=declared) for g in page.get("logGroups") or []
        if g["logGroupName"] == declared][0]
    assert "retentionInDays" not in group, (
        f"a group created with no retention never expires, which is the ABSENCE of "
        f"retentionInDays, not a value; got {group!r}"
    )

    role = _make_role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": "*"}])
    overridden = _create_function(ctx, lam, _FAIL_SRC, role, log_group=declared)
    conventional = f"/aws/lambda/{overridden}"

    cfg = lam.get_function_configuration(FunctionName=overridden)
    assert cfg["LoggingConfig"]["LogGroup"] == declared, (
        f"the declared log group must round-trip, got {cfg['LoggingConfig']!r}"
    )

    resp = lam.invoke(FunctionName=overridden, Payload=b'{"executionType": "scheduled"}')
    assert resp["FunctionError"] == "Unhandled", (
        f"the handler raises, so the invocation must report FunctionError Unhandled, got "
        f"{resp.get('FunctionError')!r}"
    )

    # (b) THE DECLARED GROUP RECEIVED — the positive proof that must come first.
    hits = _poll_until(lambda: _find(cwl, declared, "RuntimeError"), bool, timeout_s=180.0,
                       interval_s=4.0,
                       description=f"the declared group {declared} received the traceback")
    assert len(hits) >= 1, (
        f"nothing matching RuntimeError reached {declared!r}; found {len(hits)} events"
    )
    assert any(_FAIL_MESSAGE in e["message"] for e in hits), (
        f"the traceback in the declared group must carry the handler's message; got "
        f"{[e['message'][:160] for e in hits]!r}"
    )
    assert all(e["logStreamName"] for e in hits), (
        f"each event must name the stream it came from, got {hits!r}"
    )

    # (c) THE CLAIM: the convention-named group was never created.
    assert not _group_exists(cwl, conventional), (
        f"a function with a declared log group must not also create {conventional!r} — an emulator "
        f"that creates it anyway sends every investigator to the wrong place"
    )
    assert _streams(cwl, conventional) == [], (
        f"{conventional!r} must have no streams, got {_streams(cwl, conventional)!r}"
    )

    # (d) THE CONTROL that closes the loop: no override, and the convention IS used.
    plain = _create_function(ctx, lam, _FAIL_SRC, role)
    plain_group = f"/aws/lambda/{plain}"
    plain_cfg = lam.get_function_configuration(FunctionName=plain)
    assert plain_cfg["LoggingConfig"]["LogGroup"] == plain_group, (
        f"with no override the LoggingConfig defaults to the convention, got "
        f"{plain_cfg['LoggingConfig']!r}"
    )
    resp = lam.invoke(FunctionName=plain, Payload=b'{"executionType": "scheduled"}')
    assert resp["FunctionError"] == "Unhandled", (
        f"the control invocation must also raise, got {resp.get('FunctionError')!r}"
    )
    control_hits = _poll_until(
        lambda: _find(cwl, plain_group, "RuntimeError"), bool, timeout_s=180.0, interval_s=4.0,
        description=f"the convention-named group {plain_group} received the control traceback")
    assert len(control_hits) >= 1, (
        f"the control function's traceback must reach {plain_group!r} — without it the absence "
        f"asserted above would pass against an emulator that logs nowhere; found "
        f"{len(control_hits)} events"
    )
    assert any(_FAIL_MESSAGE in e["message"] for e in control_hits), (
        f"the control traceback in {plain_group!r} must carry the handler's message; got "
        f"{[e['message'][:160] for e in control_hits]!r}"
    )
    # The absence window is now at least the control's own delivery latency: the overridden
    # function's convention-named group must STILL not exist.
    assert not _group_exists(cwl, conventional), (
        f"{conventional!r} appeared after the control delivered — the declared-group override "
        f"must keep the convention-named group from ever being created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
