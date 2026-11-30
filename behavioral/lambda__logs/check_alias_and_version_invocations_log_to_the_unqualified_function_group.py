"""alias-and-version-invocations-log-to-the-unqualified-function-group."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-and-version-invocations-log-to-the-unqualified-function-group"
GROUP = "default-log-group"
SERVICES = ["lambda", "logs"]

_HANDLER = """
def handler(event, context):
    print("via " + event["via"] + " " + event["token"])
    return {"group": context.log_group_name, "stream": context.log_stream_name,
            "version": context.function_version}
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


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("qual.py", _HANDLER)
    return buf.getvalue()


def _token_lines(logs, group: str, token: str) -> dict[str, str]:
    """``{stream: message}`` for every event in ``group`` carrying ``token``."""
    out: dict[str, str] = {}
    for page in logs.get_paginator("filter_log_events").paginate(
        logGroupName=group, filterPattern=f'"{token}"'
    ):
        for e in page["events"]:
            out[e["message"]] = e["logStreamName"]
    return out


@tags("axis:happy-path", "cap:c3", "concern:data-plane",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """Invoking a published version or an alias writes to the same /aws/lambda/<name> group as the
    unqualified function: no per-qualifier group appears, and each line sits in its version's stream.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-aq-")
    role = ctx.unique_name("sim2real-xsvc-aq-role-")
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

    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="qual.handler",
                Code={"ZipFile": _archive()}, Timeout=15, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not assumable until IAM propagates it.
            if "cannot be assumed" not in exc.response["Error"].get("Message", "") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    # Deleting the function removes its versions and aliases with it.
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    version = lam.publish_version(FunctionName=fn)["Version"]
    assert version == "1", f"the first published version is {version!r}, expected '1'"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, Qualifier=version, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    lam.create_alias(FunctionName=fn, Name="live", FunctionVersion=version)

    token = ctx.unique_name("q-")
    reported = {}
    for via, qualifier in (("latest", None), ("version", version), ("alias", "live")):
        kw = {"FunctionName": fn,
              "Payload": json.dumps({"via": via, "token": token}).encode()}
        if qualifier:
            kw["Qualifier"] = qualifier
        resp = lam.invoke(**kw)
        assert "FunctionError" not in resp, f"{via} invoke failed: {resp['Payload'].read()!r}"
        reported[via] = json.loads(resp["Payload"].read())

    for via, body in reported.items():
        assert body["group"] == group, (
            f"the {via} invocation reported log group {body['group']!r}, expected {group!r}"
        )
    assert reported["latest"]["version"] == "$LATEST", f"$LATEST ran {reported['latest']!r}"
    assert reported["version"]["version"] == "1", f"version 1 ran {reported['version']!r}"
    assert reported["alias"]["version"] == "1", f"the alias ran {reported['alias']!r}"
    assert "[$LATEST]" in reported["latest"]["stream"], (
        f"the $LATEST stream name {reported['latest']['stream']!r} lacks its [$LATEST] qualifier"
    )
    for via in ("version", "alias"):
        assert "[1]" in reported[via]["stream"], (
            f"the {via} stream name {reported[via]['stream']!r} lacks the [1] qualifier"
        )

    want = {f"via {via} {token}\n": reported[via]["stream"] for via in reported}
    deadline = time.monotonic() + 120
    while True:
        try:
            lines = _token_lines(logs, group, token)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            lines = {}
        if set(lines) >= set(want):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after 120s the group held {sorted(lines)!r}, expected {sorted(want)!r}"
            )
        time.sleep(3)
    assert lines == want, (
        f"lines by stream in {group!r} were {sorted(lines.items())!r}, expected "
        f"{sorted(want.items())!r}"
    )

    groups = sorted(
        g["logGroupName"]
        for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=group)
        for g in page["logGroups"]
    )
    assert groups == [group], (
        f"log groups under the function's prefix are {groups!r}; expected only {group!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
