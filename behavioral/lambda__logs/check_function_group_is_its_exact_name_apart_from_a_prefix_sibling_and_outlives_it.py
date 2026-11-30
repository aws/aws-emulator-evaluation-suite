"""function-group-is-its-exact-name-apart-from-a-prefix-sibling-and-outlives-it."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-group-is-its-exact-name-apart-from-a-prefix-sibling-and-outlives-it"
GROUP = "default-log-group"
SERVICES = ["lambda", "logs"]

_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_HANDLER = (
    "def handler(event, context):\n"
    "    print('tag=' + event['tag'])\n"
    "    return 'done'\n"
)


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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", _HANDLER)
    return buf.getvalue()


def _lines(logs, group: str) -> list[str]:
    """Every message in ``group``; empty while Lambda has not created it yet."""
    out: list[str] = []
    try:
        for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
            out.extend(e["message"] for e in page["events"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return out


def _wait_for_line(logs, group: str, needle: str, *, budget_s: float = 150.0) -> list[str]:
    """Poll ``group`` until a message contains ``needle``; return every message then present."""
    deadline = time.monotonic() + budget_s
    while True:
        lines = _lines(logs, group)
        if any(needle in line for line in lines):
            return lines
        if time.monotonic() > deadline:
            raise AssertionError(f"{needle!r} never reached {group!r}; saw {len(lines)} lines")
        time.sleep(3)


def _group_names(logs, prefix: str) -> set[str]:
    pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix)
    return {g["logGroupName"] for page in pages for g in page["logGroups"]}


def _new_function(lam, name: str, role_arn: str) -> None:
    """Create ``name``, retrying while Lambda cannot yet assume the freshly created role."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=10, Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))  # role propagation has no observable condition


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """A function logs to /aws/lambda/<name> by default, kept apart from a function whose name
    extends it, and that group with its lines stays readable after the function is deleted.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    short = ctx.unique_name("sim2real-xsvc-pg-")
    longer = f"{short}-ext"
    short_group, long_group = f"/aws/lambda/{short}", f"/aws/lambda/{longer}"

    role = ctx.unique_name("sim2real-xsvc-pg-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_BASIC_POLICY), "NoSuchEntity"))

    for name in (short, longer):
        ctx.on_cleanup(lambda g=f"/aws/lambda/{name}": _reap_log_group(logs, g))
        _new_function(lam, name, role_arn)
        ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                                 "ResourceNotFoundException"))
    for name in (short, longer):
        lam.get_waiter("function_active_v2").wait(
            FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    logging_config = lam.get_function_configuration(FunctionName=short)["LoggingConfig"]
    assert logging_config.get("LogGroup") == short_group, (
        f"default LoggingConfig.LogGroup is {logging_config.get('LogGroup')!r}, not {short_group!r}"
    )
    assert logging_config.get("LogFormat") == "Text", (
        f"default LoggingConfig.LogFormat is {logging_config.get('LogFormat')!r}"
    )

    tag_short, tag_long = ctx.unique_name("s-"), ctx.unique_name("l-")
    for name, tag in ((short, tag_short), (longer, tag_long)):
        resp = lam.invoke(FunctionName=name, Payload=json.dumps({"tag": tag}))
        assert "FunctionError" not in resp, f"{name!r} raised {resp.get('FunctionError')!r}"

    _wait_for_line(logs, long_group, f"tag={tag_long}")
    short_lines = _wait_for_line(logs, short_group, f"tag={tag_short}")
    strays = [line for line in short_lines if f"tag={tag_long}" in line]
    assert strays == [], f"the sibling's line landed in {short_group!r}: {strays!r}"
    long_lines = _lines(logs, long_group)
    strays = [line for line in long_lines if f"tag={tag_short}" in line]
    assert strays == [], f"the shorter function's line landed in the sibling's group: {strays!r}"

    names = _group_names(logs, short_group)
    assert {short_group, long_group} <= names, (
        f"a prefix listing of {short_group!r} returned {sorted(names)!r}"
    )

    lam.delete_function(FunctionName=short)
    try:
        lam.get_function(FunctionName=short)
        raise AssertionError("get_function still found the deleted function")
    except ClientError as exc:
        err = exc.response["Error"]
        expected = f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{short}"
        assert (err["Code"], err["Message"]) == ("ResourceNotFoundException", expected), (
            f"reading the deleted function gave {(err['Code'], err['Message'])!r}"
        )

    remaining = _group_names(logs, short_group)
    assert short_group in remaining, (
        f"deleting the function removed its log group; listing shows {sorted(remaining)!r}"
    )
    kept = _lines(logs, short_group)
    assert any(f"tag={tag_short}" in line for line in kept), (
        f"the deleted function's line is gone from its group; {len(kept)} lines remain"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
