"""delete-function-answers-no-content-and-its-log-group-outlives-it."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-function-answers-no-content-and-its-log-group-outlives-it"
GROUP = "lifecycle"
SERVICES = ["lambda"]

_HANDLER = """\
def handler(event, context):
    print("marker=" + event["marker"])
    return {"seen": event["marker"]}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _HANDLER)
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _marker_events(logs, group: str, marker: str) -> list:
    try:
        return logs.filter_log_events(
            logGroupName=group, filterPattern=f'"marker={marker}"'
        )["events"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _await_marker(logs, group: str, marker: str, budget_s: float = 150.0) -> list:
    """Poll the function's log group until the invocation's marker line is readable."""
    deadline = time.monotonic() + budget_s
    while True:
        events = _marker_events(logs, group, marker)
        if events:
            return events
        if time.monotonic() > deadline:
            raise AssertionError(f"no log line carrying the marker reached {group} in {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """DeleteFunction answers 204 for a version, which is then unreadable and uninvocable and whose
    repeat delete answers 204 again, and for the whole function, which is then unreadable,
    uninvocable and undeletable, while the function's log group and its lines persist.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/example_lambda_DeleteFunction_section.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/python-logging.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-delnc-")
    role_name = ctx.unique_name("sim2real-delnc-role-")
    group = f"/aws/lambda/{fn}"
    marker = ctx.unique_name("m-")

    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="own-log-group", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [
                f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}",
                f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*",
            ],
        }],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="own-log-group"),
        "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    delay = 2.0
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": _package()}, Timeout=10, MemorySize=128, Publish=True,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role created moments ago is refused until IAM propagates it to Lambda.
            if attempt == 9 or not (err["Code"] == "InvalidParameterValueException"
                                    and "cannot be assumed by Lambda" in err.get("Message", "")):
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    fn_arn = created["FunctionArn"]
    assert created["Version"] == "1", f"Publish=True created version {created['Version']!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    out = lam.invoke(FunctionName=fn, Payload=json.dumps({"marker": marker}).encode())
    body = json.loads(out["Payload"].read())
    assert out["StatusCode"] == 200 and body == {"seen": marker}, (
        f"the live function answered {out['StatusCode']!r} with {body!r}"
    )
    before = _await_marker(logs, group, marker)

    dropped = lam.delete_function(FunctionName=fn, Qualifier="1")
    assert dropped["StatusCode"] == 204, (
        f"deleting version 1 answered {dropped['StatusCode']!r}, expected 204"
    )
    got = _refusal(lambda: lam.get_function(FunctionName=fn, Qualifier="1"))
    assert got == ("ResourceNotFoundException", f"Function not found: {fn_arn}:1"), (
        f"reading the deleted version gave {got!r}"
    )
    got = _refusal(lambda: lam.invoke(FunctionName=fn, Qualifier="1", Payload=b"{}"))
    assert got == ("ResourceNotFoundException", f"Function not found: {fn_arn}:1"), (
        f"invoking the deleted version gave {got!r}"
    )
    again = lam.delete_function(FunctionName=fn, Qualifier="1")
    assert again["StatusCode"] == 204, (
        f"deleting the deleted version a second time answered {again['StatusCode']!r}, "
        "expected 204"
    )
    still = lam.get_function(FunctionName=fn)["Configuration"]
    assert still["FunctionArn"] == fn_arn and still["Version"] == "$LATEST", (
        f"after the version delete the function read back as {still['FunctionArn']!r} "
        f"version {still['Version']!r}"
    )

    gone = lam.delete_function(FunctionName=fn_arn)
    assert gone["StatusCode"] == 204, (
        f"deleting the function by its ARN answered {gone['StatusCode']!r}, expected 204"
    )
    missing = ("ResourceNotFoundException", f"Function not found: {fn_arn}")
    got = _refusal(lambda: lam.get_function(FunctionName=fn))
    assert got == missing, f"reading the deleted function gave {got!r}"
    got = _refusal(lambda: lam.invoke(FunctionName=fn, Payload=b"{}"))
    # An unqualified invoke resolves to $LATEST, and the refusal names that qualified ARN.
    assert got == ("ResourceNotFoundException", f"Function not found: {fn_arn}:$LATEST"), (
        f"invoking the deleted function gave {got!r}"
    )
    got = _refusal(lambda: lam.delete_function(FunctionName=fn))
    assert got == missing, f"deleting the function a second time gave {got!r}"

    names = [g["logGroupName"]
             for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]]
    assert group in names, f"the function's log group is gone after DeleteFunction: {names!r}"
    after = _marker_events(logs, group, marker)
    assert [e["message"] for e in after] == [e["message"] for e in before], (
        f"the invocation's log lines changed after the delete: {len(before)} before, "
        f"{len(after)} after"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
