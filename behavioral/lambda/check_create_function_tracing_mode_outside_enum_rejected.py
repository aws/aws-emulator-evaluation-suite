"""create-function-tracing-mode-outside-enum-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-tracing-mode-outside-enum-rejected"
GROUP = "create_function"
SERVICES = ["lambda"]

_RUNTIME = "python3.13"
_ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."

_SOURCE = '''
def handler(event, context):
    return {"echo": event.get("say"), "fn": context.function_name}
'''


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE)
    return buf.getvalue()


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _teardown(undo, *gone_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=5.0, budget_s=120.0):
    """Delete ``name`` until several reads in a row find it absent; a late flush can recreate it."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _bare_role(ctx, iam):
    """An execution role Lambda may assume, with no permissions of its own."""
    name = ctx.unique_name("sim2real-tracing-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_once_role_assumable(lam, **params):
    """CreateFunction, retried with backoff only while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return lam.create_function(**params)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err.get("Message") != _ROLE_PENDING:
                raise
            if attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction refuses a TracingConfig mode outside Active and PassThrough and creates
    nothing invocable; the same request with the case-exact PassThrough creates a working function.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _bare_role(ctx, iam)
    fn = ctx.unique_name("sim2real-tracing-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    def request(mode):
        return dict(FunctionName=fn, Runtime=_RUNTIME, Handler="main.handler", Role=role_arn,
                    Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
                    TracingConfig={"Mode": mode}, Tags={"sim2real": CHECK})

    # A role not yet assumable is retried, so the graded refusal is the mode's, never the role's.
    got = None
    for attempt in range(8):
        try:
            refused = lam.create_function(**request("Passthrough"))
        except ClientError as exc:
            err = exc.response["Error"]
            got = (err["Code"], err.get("Message"))
            if got != ("InvalidParameterValueException", _ROLE_PENDING) or attempt == 7:
                break
            time.sleep(min(2 ** attempt, 20))
        else:
            ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                                     "ResourceNotFoundException"))
            raise AssertionError(f"TracingConfig mode 'Passthrough' was accepted: {refused!r}")
    # AWS names the enum set as [event] here, not the two modes the API accepts.
    want = ("ValidationException",
            "1 validation error detected: Value 'Passthrough' at 'tracingConfig.mode' failed to "
            "satisfy constraint: Member must satisfy enum value set: [event]")
    assert got == want, f"TracingConfig mode 'Passthrough' answered {got!r}, expected {want!r}"

    missing = _refusal(lambda: lam.invoke(FunctionName=fn, Payload=b'{"say": "early"}'))

    created = _create_once_role_assumable(lam, **request("PassThrough"))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    partition = created["FunctionArn"].split(":")[1]
    expected_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    assert created["FunctionArn"] == expected_arn, (
        f"the created function's ARN has the wrong shape: {created['FunctionArn'].split(':')[2:4]!r}")
    assert missing == ("ResourceNotFoundException", f"Function not found: {expected_arn}:$LATEST"), (
        f"invoking the refused function answered {missing[0]!r} {missing[1]!r}, expected "
        "ResourceNotFoundException with the function-not-found text")

    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    config = lam.get_function_configuration(FunctionName=fn)
    assert config["TracingConfig"] == {"Mode": "PassThrough"}, (
        f"the stored tracing config is {config['TracingConfig']!r}, expected PassThrough")

    resp = lam.invoke(FunctionName=fn, Payload=b'{"say": "served"}')
    assert "FunctionError" not in resp, f"the invocation reported {resp.get('FunctionError')!r}"
    body = json.loads(resp["Payload"].read())
    assert body == {"echo": "served", "fn": fn}, f"the function returned {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
