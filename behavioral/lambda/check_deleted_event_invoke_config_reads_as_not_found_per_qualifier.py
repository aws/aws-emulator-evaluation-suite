"""deleted-event-invoke-config-reads-as-not-found-per-qualifier."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-event-invoke-config-reads-as-not-found-per-qualifier"
GROUP = "async-invocation"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return len(event)\n"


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


def _refused(call):
    """(code, HTTP status, message) of the refusal ``call`` raises; a success raises."""
    try:
        out = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"],
                exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _assumable_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-eic-del-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_function(lam, name: str) -> None:
    """Delete the function and wait until a read misses it, so its role outlives it."""
    _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")()
    for _ in range(15):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name} is still readable after its delete")


def _configured(lam, fn: str) -> set[str]:
    arns: set[str] = set()
    for page in lam.get_paginator("list_function_event_invoke_configs").paginate(FunctionName=fn):
        arns.update(c["FunctionArn"] for c in page["FunctionEventInvokeConfigs"])
    return arns


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting the $LATEST event invoke config makes its get, delete and update answer 404 while
    the version's config is untouched, and a new put on $LATEST is accepted again.
    """
    lam = ctx.client("lambda")
    role_arn = _assumable_role(ctx, ctx.client("iam"))
    fn = ctx.unique_name("sim2real-eic-del-fn-")
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in err.get("Message", "") and attempt < 9):
                time.sleep(min(2 ** attempt, 10))
                continue
            raise
    ctx.on_cleanup(lambda: _delete_function(lam, fn))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    version = lam.publish_version(FunctionName=fn)["Version"]

    for qualifier, retries in (("$LATEST", 1), (version, 2)):
        lam.put_function_event_invoke_config(FunctionName=fn, Qualifier=qualifier,
                                             MaximumRetryAttempts=retries,
                                             MaximumEventAgeInSeconds=300)
        ctx.on_cleanup(_teardown(
            lambda q=qualifier: lam.delete_function_event_invoke_config(
                FunctionName=fn, Qualifier=q),
            "ResourceNotFoundException"))
    live = lam.get_function_event_invoke_config(FunctionName=fn, Qualifier="$LATEST")
    assert live["MaximumRetryAttempts"] == 1, (
        f"$LATEST config read before delete carries retries {live['MaximumRetryAttempts']!r}")

    lam.delete_function_event_invoke_config(FunctionName=fn, Qualifier="$LATEST")

    latest_arn = f"{fn_arn}:$LATEST"
    want = ("ResourceNotFoundException", 404,
            f"The function {latest_arn} doesn't have an EventInvokeConfig")
    deadline = time.monotonic() + 30
    got = None
    while time.monotonic() < deadline:
        try:
            lam.get_function_event_invoke_config(FunctionName=fn, Qualifier="$LATEST")
        except ClientError as exc:
            got = (exc.response["Error"]["Code"],
                   exc.response["ResponseMetadata"]["HTTPStatusCode"],
                   exc.response["Error"].get("Message", ""))
            break
        time.sleep(2)
    assert got == want, f"get after delete: expected {want!r}, got {got!r}"

    got = _refused(lambda: lam.delete_function_event_invoke_config(
        FunctionName=fn, Qualifier="$LATEST"))
    assert got == want, f"a second delete: expected {want!r}, got {got!r}"

    got = _refused(lambda: lam.update_function_event_invoke_config(
        FunctionName=fn, Qualifier="$LATEST", MaximumRetryAttempts=0))
    assert got == want, f"update after delete: expected {want!r}, got {got!r}"

    kept = lam.get_function_event_invoke_config(FunctionName=fn, Qualifier=version)
    assert kept["MaximumRetryAttempts"] == 2 and kept["FunctionArn"] == f"{fn_arn}:{version}", (
        f"version {version} config must be untouched: retries {kept['MaximumRetryAttempts']!r}, "
        f"ARN length {len(kept['FunctionArn'])}")
    listed = _configured(lam, fn)
    assert listed == {f"{fn_arn}:{version}"}, (
        f"only the version's config may remain listed; listed {len(listed)} ARN(s), "
        f"$LATEST present: {latest_arn in listed!r}")

    lam.put_function_event_invoke_config(FunctionName=fn, Qualifier="$LATEST",
                                         MaximumRetryAttempts=0)
    back = lam.get_function_event_invoke_config(FunctionName=fn, Qualifier="$LATEST")
    assert back["MaximumRetryAttempts"] == 0, (
        f"a new put after the delete must be readable, got retries {back['MaximumRetryAttempts']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
