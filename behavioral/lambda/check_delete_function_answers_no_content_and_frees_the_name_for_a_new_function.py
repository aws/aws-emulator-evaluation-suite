"""delete-function-answers-no-content-and-frees-the-name-for-a-new-function."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-function-answers-no-content-and-frees-the-name-for-a-new-function"
GROUP = "function-lifecycle"
SERVICES = ["lambda"]

_SOURCE = '''
MARK = "{mark}"


def handler(event, context):
    return {{"mark": MARK}}
'''

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _invoke_refusal(lam, name: str, budget_s: float = 90.0) -> tuple[str, str]:
    """The refusal Invoke reaches once the delete has propagated to the invoke path."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            resp = lam.invoke(FunctionName=name, Payload=b"{}")
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        resp["Payload"].read()
        if time.monotonic() > deadline:
            raise AssertionError(f"Invoke still ran the deleted function after {budget_s}s")
        time.sleep(2)


def _package(mark: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", _SOURCE.format(mark=mark))
    return out.getvalue()


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-delfn-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_ASSUME),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create(lam, name: str, role: str, mark: str) -> str:
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role, Handler="app.handler",
                Code={"ZipFile": _package(mark)}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            # A just-created role is not assumable by Lambda for a few seconds.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("CreateFunction never succeeded within its role-propagation retries")


def _mark_of(lam, name: str) -> str:
    resp = lam.invoke(FunctionName=name, Payload=b"{}")
    body = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke answered {resp['StatusCode']!r} {resp.get('FunctionError')!r}: {body[:300]!r}"
    )
    return json.loads(body)["mark"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteFunction answers 204 with no body; afterwards the function is unreadable, uninvokable
    and undeletable, and its name serves a newly created function's code.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-delfn-")
    role = _role(ctx)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))

    first_mark = ctx.unique_name("first-")
    arn = _create(lam, name, role, first_mark)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    assert _mark_of(lam, name) == first_mark, "the first function did not serve its own code"

    deleted = lam.delete_function(FunctionName=arn)
    status = deleted["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"DeleteFunction answered HTTP {status!r}, expected 204 No Content"
    assert deleted.get("StatusCode") == 204, (
        f"DeleteFunction's StatusCode member is {deleted.get('StatusCode')!r}, expected 204"
    )
    body_keys = sorted(k for k in deleted if k not in ("ResponseMetadata", "StatusCode"))
    assert body_keys == [], f"DeleteFunction's 204 carried response members {body_keys!r}"

    code, message = _refusal(lambda: lam.get_function(FunctionName=name))
    assert code == "ResourceNotFoundException", f"GetFunction of the deleted function: {code!r}"
    assert message.startswith("Function not found: arn:"), f"GetFunction message {message!r}"
    assert message.endswith(f":function:{name}"), f"GetFunction message {message!r}"

    code, message = _invoke_refusal(lam, name)
    assert code == "ResourceNotFoundException", f"Invoke of the deleted function: {code!r}"
    assert message.startswith("Function not found: arn:"), f"Invoke message {message!r}"
    assert message.endswith(f":function:{name}:$LATEST"), f"Invoke message {message!r}"

    code, message = _refusal(lambda: lam.delete_function(FunctionName=name))
    assert code == "ResourceNotFoundException", f"a second DeleteFunction: {code!r}"
    assert message.startswith("Function not found: arn:"), f"second delete message {message!r}"
    assert message.endswith(f":function:{name}"), f"second delete message {message!r}"

    second_mark = ctx.unique_name("second-")
    reborn = _create(lam, name, role, second_mark)
    assert reborn == arn, f"the recreated function's ARN matches the first one's: {reborn == arn}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    deadline = time.monotonic() + 90
    served = _mark_of(lam, name)
    while served != second_mark and time.monotonic() < deadline:
        time.sleep(2)  # an invoke may reach the earlier function's code until the create settles
        served = _mark_of(lam, name)
    assert served == second_mark, (
        f"the reused name served mark {served!r}; expected the new function's own code"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
