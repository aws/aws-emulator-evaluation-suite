"""snapstart-version-invoked-while-initializing-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapstart-version-invoked-while-initializing-rejected"
GROUP = "snapstart"
SERVICES = ["lambda"]

_SOURCE = """\
import json


def handler(event, context):
    print("seen-marker " + event["marker"])
    return {"marker": event["marker"], "version": context.function_version}
"""

_POLICY_ARN = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 10, interval_s: float = 2.0,
                    budget_s: float = 150.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _create_function(lam, **kwargs) -> str:
    """CreateFunction, retried while the new execution role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            # IAM propagation exposes no condition to poll; the retry is what makes it correct.
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _wait_active(lam, ctx, fn: str, qualifier: str | None = None) -> dict:
    """Poll a function or version until it is Active; Failed or a timeout raises."""
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + cap
    args = {"FunctionName": fn, **({"Qualifier": qualifier} if qualifier else {})}
    while True:
        cfg = lam.get_function_configuration(**args)
        if cfg["State"] == "Failed":
            raise AssertionError(f"{qualifier or '$LATEST'} reached State=Failed: "
                                 f"{cfg.get('StateReasonCode')!r}")
        if cfg["State"] == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"):
            return cfg
        if time.monotonic() > deadline:
            raise AssertionError(f"{qualifier or '$LATEST'} still {cfg['State']!r} after {cap}s")
        time.sleep(2)


def _markers_logged(logs, group: str, marker: str) -> list:
    """Log lines in ``group`` that name ``marker``; an absent group holds none."""
    found = []
    kwargs = {"logGroupName": group, "filterPattern": f'"seen-marker {marker}"'}
    try:
        while True:
            page = logs.filter_log_events(**kwargs)
            found.extend(e["message"] for e in page["events"])
            token = page.get("nextToken")
            if not token:
                return found
            kwargs["nextToken"] = token
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return found
        raise


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A just-published SnapStart version refuses Invoke while Lambda snapshots it, runs no
    handler for that call, and serves the identical request once the version is Active.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/snapstart-activate.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-snapwait-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_POLICY_ARN)
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.detach_role_policy(RoleName=r, PolicyArn=_POLICY_ARN), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-snapwait-fn-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda g=group: _reap_log_group(logs, g))
    _create_function(
        lam, FunctionName=fn, Runtime="python3.13", Handler="app.handler", Role=role_arn,
        Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
        SnapStart={"ApplyOn": "PublishedVersions"}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    _wait_active(lam, ctx, fn)

    version = lam.publish_version(FunctionName=fn)["Version"]
    refused_marker = ctx.unique_name("refused-")
    refused_payload = json.dumps({"marker": refused_marker}).encode()

    got = _refusal(lambda: lam.invoke(FunctionName=fn, Qualifier=version,
                                      Payload=refused_payload))
    assert got == (
        "ResourceConflictException",
        "The operation cannot be performed at this time. "
        "The function is currently in the following state: Pending",
    ), (
        f"invoking version {version} while it initialized answered {got!r}"
    )

    cfg = _wait_active(lam, ctx, fn, version)
    status = (cfg.get("SnapStart") or {}).get("OptimizationStatus")
    assert status == "On", f"the Active version reports SnapStart OptimizationStatus {status!r}"

    # Positive control on the same version: its log line shows how long a run takes to appear.
    control_marker = ctx.unique_name("control-")
    ok = lam.invoke(FunctionName=fn, Qualifier=version,
                    Payload=json.dumps({"marker": control_marker}).encode())
    body = json.loads(ok["Payload"].read())
    assert ok["StatusCode"] == 200 and "FunctionError" not in ok, (
        f"the Active version's invoke answered {ok['StatusCode']!r} {ok.get('FunctionError')!r}"
    )
    assert body == {"marker": control_marker, "version": version}, (
        f"the Active version returned {body!r}"
    )
    start = time.monotonic()
    while not _markers_logged(logs, group, control_marker):
        if time.monotonic() - start > 120:
            raise AssertionError("the control invocation's log line never reached the log group")
        time.sleep(2)
    latency = time.monotonic() - start

    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    stray: list = []
    while True:
        stray.extend(_markers_logged(logs, group, refused_marker))
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert stray == [], f"the refused invoke still ran the handler: {stray!r}"

    retry = lam.invoke(FunctionName=fn, Qualifier=version, Payload=refused_payload)
    again = json.loads(retry["Payload"].read())
    assert retry["StatusCode"] == 200 and "FunctionError" not in retry, (
        f"the identical request on the Active version answered {retry['StatusCode']!r} "
        f"{retry.get('FunctionError')!r}"
    )
    assert again == {"marker": refused_marker, "version": version}, (
        f"the identical request on the Active version returned {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
