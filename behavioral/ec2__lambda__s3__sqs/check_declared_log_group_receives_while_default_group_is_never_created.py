"""declared-log-group-receives-while-default-group-is-never-created."""
from __future__ import annotations

import io
import json
import time
import zipfile

from behavioral_harness import tags

CHECK = "declared-log-group-receives-while-default-group-is-never-created"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "lambda", "s3", "sqs"]


@tags("axis:negative-delivery", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A function with a declared LoggingConfig.LogGroup writes there, with that group's own
    pre-set retention honoured, while /aws/lambda/<name> is never created; a sibling with no
    declaration creates and fills its default group, which carries no retention policy of its own.
    """
    lam, logs = ctx.client("lambda"), ctx.client("logs")
    role_arn = _lambda_role(ctx, [
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents",
                                       "logs:CreateLogGroup"], "Resource": "*"},
    ])

    declared_group = "/sim2real/scn/" + ctx.unique_name("reconciliation-")
    logs.create_log_group(logGroupName=declared_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_log_group(logGroupName=declared_group), "ResourceNotFoundException",
    ))
    logs.put_retention_policy(logGroupName=declared_group, retentionInDays=1)

    routed = _function(ctx, source=_MARKER, role_arn=role_arn, Timeout=30,
                       LoggingConfig={"LogFormat": "Text", "LogGroup": declared_group})
    marker = ctx.unique_name("marker-")

    # (a) the work reached a terminal state
    invoked = lam.invoke(FunctionName=routed, Payload=json.dumps({"marker": marker}).encode())
    assert invoked["StatusCode"] == 200, (
        f"the invoke returned StatusCode {invoked['StatusCode']!r}, expected 200"
    )
    assert "FunctionError" not in invoked, (
        f"the invoke reports FunctionError {invoked.get('FunctionError')!r}; the handler must succeed, "
        f"or the routing assertions below are about work that failed"
    )

    # the declaration round-trips, so the routing claim is about what was asked for
    config = lam.get_function_configuration(FunctionName=routed)
    assert config["LoggingConfig"]["LogGroup"] == declared_group, (
        f"the function reports LoggingConfig {config.get('LoggingConfig')!r}, declared "
        f"{declared_group!r}"
    )

    # (b) the DECLARED group received, with the marker the handler printed
    found = _poll(
        lambda: _find_marker(ctx, declared_group, marker),
        lambda hits: hits > 0,
        timeout_s=180.0, description=f"{declared_group} carries the marker",
    )
    assert found > 0, (
        f"the declared group {declared_group!r} carries {found} events matching the marker "
        f"{marker!r} after a successful invocation"
    )
    assert logs.describe_log_groups(
        logGroupNamePrefix=declared_group
    )["logGroups"][0]["retentionInDays"] == 1, (
        f"the declared group's retention reads "
        f"{logs.describe_log_groups(logGroupNamePrefix=declared_group)['logGroups'][0].get('retentionInDays')!r}"
        f", set to 1 — a declared retention that is not honoured silently changes how long evidence lives"
    )

    # (c) the default group was NEVER created
    assert _log_group_present(ctx, f"/aws/lambda/{routed}") is False, (
        f"/aws/lambda/{routed} exists even though the function declared {declared_group!r}; Lambda does "
        f"not create the default group when a log group is declared, and an emulator that does leaves an "
        f"operator watching the wrong group"
    )

    # (d) a control function with NO declaration creates and fills its default group
    control = _function(ctx, source=_MARKER, role_arn=role_arn, Timeout=30)
    control_marker = ctx.unique_name("control-")
    control_invoke = lam.invoke(
        FunctionName=control, Payload=json.dumps({"marker": control_marker}).encode()
    )
    assert control_invoke["StatusCode"] == 200, (
        f"the control invoke returned StatusCode {control_invoke['StatusCode']!r}"
    )
    control_hits = _poll(
        lambda: _find_marker(ctx, f"/aws/lambda/{control}", control_marker),
        lambda hits: hits > 0,
        timeout_s=180.0, description=f"/aws/lambda/{control} carries the control marker",
    )
    assert control_hits > 0, (
        f"/aws/lambda/{control} carries {control_hits} events matching {control_marker!r}; without this "
        f"the absence asserted above would be about logging not working at all"
    )

    # the contrast that matters: the DECLARED group's explicit retention survives Lambda's writes,
    # while the auto-created default group Lambda made for the control carries no retention of its
    # own — the two functions differ only in the declaration, and so does their group's retention.
    control_group = logs.describe_log_groups(
        logGroupNamePrefix=f"/aws/lambda/{control}"
    )["logGroups"][0]
    assert "retentionInDays" not in control_group, (
        f"/aws/lambda/{control} was created by Lambda itself with no retention declared, so it must "
        f"carry no retentionInDays (never expire); got {control_group.get('retentionInDays')!r}"
    )


_MARKER = """import json


def handler(event, context):
    print("SIM2REAL " + event["marker"])
    return {"marker": event["marker"]}
"""


def _find_marker(ctx, log_group: str, marker: str) -> int:
    """PAGINATED count of events in *log_group* containing *marker*, or 0 while the group is absent."""
    from botocore.exceptions import ClientError

    hits = 0
    try:
        for page in ctx.client("logs").get_paginator("filter_log_events").paginate(
            logGroupName=log_group, filterPattern=f'"{marker}"'
        ):
            hits += len(page.get("events") or [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return 0
        raise
    return hits

def _teardown(undo, *not_found: str):
    """A cleanup running `undo()` where a failed delete raises; only `not_found` means gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=3.0, description="condition",
          allow_timeout=False):
    """Poll to *predicate*. With allow_timeout the last observation is RETURNED on timeout instead of
    raising, which is what an ABSENCE assertion needs: the caller asserts on the value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if allow_timeout:
        return last
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


_LAMBDA_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


def _lambda_role(ctx, statements: list) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-scn-fnrole-")
    arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    # on_cleanup is LIFO: register delete_role first so it pops LAST, after the inline policy is gone.
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="inline"), "NoSuchEntity",
    ))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    return arn


def _zipped(source: str) -> bytes:
    """The handler as a deployment package built in memory, with no out-of-band deployment asset."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo("index.py")
        info.external_attr = 0o644 << 16
        archive.writestr(info, source)
    return buffer.getvalue()


def _function(ctx, *, source: str, role_arn: str, **kwargs) -> str:
    """CreateFunction with the bounded retry a fresh IAM role needs, then polled out of Pending.

    A role that has just been created is not immediately assumable by Lambda and the create fails
    InvalidParameterValueException. IAM exposes no condition reporting that a role has become effective,
    so a bounded retry at FIRST USE is what makes this correct; CloudFormation hides the same wait
    inside its resource handler and a carve inherits none of it. Measured: two retries were needed.
    """
    from botocore.exceptions import ClientError

    lam = ctx.client("lambda")
    name = kwargs.pop("FunctionName", None) or ctx.unique_name("sim2real-scn-fn-")
    ctx.on_cleanup(lambda: _drop_function(ctx, name))
    deadline = time.monotonic() + 180.0
    last = None
    while True:
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zipped(source)}, Tags={"sim2real": CHECK}, **kwargs,
            )
            break
        except ClientError as exc:
            last = exc
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"CreateFunction still refused after 180s of role propagation: {last}"
                ) from exc
            time.sleep(5)
    config = _poll(
        lambda: lam.get_function_configuration(FunctionName=name),
        lambda c: c["State"] != "Pending",
        timeout_s=300.0, description=f"function {name} left Pending",
    )
    assert config["State"] == "Active", (
        f"function {name} reached state {config['State']!r} ({config.get('StateReason')!r}), not Active"
    )
    return name


def _drop_function(ctx, name: str) -> None:
    """Delete the function AND the log group Lambda created for it.

    delete_function does not remove /aws/lambda/<name>, and a stream buffered by an invocation that
    already returned can flush after the delete and recreate the group — so this is a bounded LOOP, not
    a single delete.
    """
    drop_fn = _teardown(
        lambda: ctx.client("lambda").delete_function(FunctionName=name), "ResourceNotFoundException",
    )
    drop_fn()
    logs = ctx.client("logs")
    group = f"/aws/lambda/{name}"
    for _ in range(4):
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")()
        time.sleep(2)
        if not _log_group_present(ctx, group):
            return
    raise AssertionError(f"{group} kept reappearing after four delete rounds")


def _log_group_present(ctx, log_group: str) -> bool:
    for page in ctx.client("logs").get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=log_group
    ):
        if any(g["logGroupName"] == log_group for g in page["logGroups"]):
            return True
    return False


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
