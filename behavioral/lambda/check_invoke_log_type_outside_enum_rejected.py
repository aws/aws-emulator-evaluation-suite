"""invoke-log-type-outside-enum-rejected."""

from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-log-type-outside-enum-rejected"
GROUP = "invoke"
SERVICES = ["lambda"]

_RUNTIME = "python3.13"
_LOGGING_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."

# The handler stamps a tag named after the payload's mark onto its own function, so every
# invocation that really ran leaves a trace readable through ListTags.
_SOURCE = '''
import boto3

_client = boto3.client("lambda")


def handler(event, context):
    mark = event["mark"]
    print("handled mark " + mark)
    try:
        _client.tag_resource(Resource=context.invoked_function_arn, Tags={"ran-" + mark: "yes"})
    except Exception as exc:
        code = getattr(exc, "response", {}).get("Error", {}).get("Code")
        return {"mark": mark, "stamped": False, "why": code}
    return {"mark": mark, "stamped": True}
'''


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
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


def _execution_role(ctx, iam, fn):
    name = ctx.unique_name("sim2real-logtype-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_LOGGING_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_LOGGING_POLICY), "NoSuchEntity"))
    # Granted before the function exists, so the grant propagates while the role does.
    stamp = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "lambda:TagResource",
        "Resource": f"arn:*:lambda:{ctx.region}:{ctx.account}:function:{fn}"}]}
    iam.put_role_policy(RoleName=name, PolicyName="stamp-own-function",
                        PolicyDocument=json.dumps(stamp))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="stamp-own-function"),
        "NoSuchEntity"))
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


def _invoke(lam, fn, mark, **extra):
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"mark": mark}).encode(), **extra)
    body = json.loads(resp["Payload"].read())
    return resp, body


def _ran_marks(lam, arn):
    found = lam.list_tags(Resource=arn)["Tags"]
    return sorted(k[len("ran-"):] for k in found if k.startswith("ran-"))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Invoke refuses a LogType outside None and Tail without running the handler, while the
    case-exact neighbour Tail runs it and returns the tail of that invocation's log.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn = ctx.unique_name("sim2real-logtype-fn-")
    role_arn = _execution_role(ctx, iam, fn)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    created = _create_once_role_assumable(
        lam, FunctionName=fn, Runtime=_RUNTIME, Handler="app.handler", Role=role_arn,
        Code={"ZipFile": _package()}, Timeout=20, MemorySize=128,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    fn_arn = created["FunctionArn"]
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # Positive control: the handler runs and can stamp its function (the grant may still be
    # propagating, which the handler reports instead of failing).
    for attempt in range(10):
        _, first = _invoke(lam, fn, "baseline")
        if first.get("stamped"):
            break
        assert first.get("why") == "AccessDeniedException", f"stamping failed unexpectedly: {first!r}"
        time.sleep(min(2 ** attempt, 20))
    assert first == {"mark": "baseline", "stamped": True}, (
        f"the baseline invocation never stamped its function: {first!r}")

    got = _refusal(lambda: _invoke(lam, fn, "refused", LogType="tail"))
    want = ("ValidationException",
            "1 validation error detected: Value 'tail' at 'logType' failed to satisfy "
            "constraint: Member must satisfy enum value set: [Tail, None]")
    assert got == want, f"LogType 'tail' answered {got!r}, expected {want!r}"

    resp, after = _invoke(lam, fn, "neighbour", LogType="Tail")
    assert after == {"mark": "neighbour", "stamped": True}, (
        f"the LogType=Tail invocation returned {after!r}")
    assert "FunctionError" not in resp, f"the Tail invocation reported {resp.get('FunctionError')!r}"
    tail = base64.b64decode(resp["LogResult"]).decode("utf-8", "replace")
    assert "handled mark neighbour" in tail, f"the Tail log does not carry this invocation: {tail!r}"
    assert "handled mark baseline" not in tail, f"the Tail log carries an earlier invocation: {tail!r}"

    marks = _ran_marks(lam, fn_arn)
    assert marks == ["baseline", "neighbour"], (
        f"invocations that ran, by their stamps: {marks!r}; the refused one must not appear")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
