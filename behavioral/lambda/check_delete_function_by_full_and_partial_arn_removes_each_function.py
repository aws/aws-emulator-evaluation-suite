"""delete-function-by-full-and-partial-arn-removes-each-function."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-function-by-full-and-partial-arn-removes-each-function"
GROUP = "delete-function"
SERVICES = ["lambda"]

_HANDLER = "def handler(event, context):\n    return {'echo': event.get('n')}\n"

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _undo(fn, *gone_codes: str):
    """Run ``fn`` at cleanup; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _clear_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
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
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(2)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _HANDLER)
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to fail but returned {got!r}")


def _invoke_refused_eventually(lam, name: str, budget_s: float = 90.0) -> tuple[str, str]:
    """(code, message) of the first refused Invoke of ``name``; the invoke path may keep serving
    a just-deleted function briefly, so a success is retried until ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            out = lam.invoke(FunctionName=name, Payload=b"{}")
        except ClientError as exc:
            err = exc.response["Error"]
            return err.get("Code", ""), err.get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(
                f"Invoke of deleted {name!r} still succeeded after {budget_s}s: "
                f"status {out.get('StatusCode')!r}"
            )
        time.sleep(2)


def _new_function(ctx, lam, logs, role_arn: str) -> dict:
    name = ctx.unique_name("sim2real-delarn-")
    ctx.on_cleanup(lambda n=name: _clear_log_group(logs, f"/aws/lambda/{n}"))
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="main.handler",
                Role=role_arn, Code={"ZipFile": _package()}, Timeout=10,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_undo(lambda n=name: lam.delete_function(FunctionName=n),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return made


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteFunction removes the function it names whether given its full ARN or its partial
    ARN (account:function:name): each is then unreadable, and uninvocable once the delete settles.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_DeleteFunction.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-delarn-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    full = _new_function(ctx, lam, logs, role_arn)
    part = _new_function(ctx, lam, logs, role_arn)
    expected_full = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{full['FunctionName']}"
    assert full["FunctionArn"] == expected_full, (
        f"CreateFunction returned FunctionArn {full['FunctionArn']!r}, expected {expected_full!r}"
    )

    for made, n in ((full, 1), (part, 2)):
        out = lam.invoke(FunctionName=made["FunctionName"], Payload=json.dumps({"n": n}))
        body = json.loads(out["Payload"].read())
        assert out.get("FunctionError") is None and body == {"echo": n}, (
            f"invoking {made['FunctionName']!r} before any delete answered "
            f"{out.get('FunctionError')!r} {body!r}, expected {{'echo': {n}}}"
        )

    deleted = lam.delete_function(FunctionName=full["FunctionArn"])
    assert deleted["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"DeleteFunction by full ARN answered HTTP {deleted['ResponseMetadata']['HTTPStatusCode']}"
    )
    partial_arn = f"{ctx.account}:function:{part['FunctionName']}"
    deleted = lam.delete_function(FunctionName=partial_arn)
    assert deleted["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"DeleteFunction by partial ARN answered HTTP {deleted['ResponseMetadata']['HTTPStatusCode']}"
    )

    for made in (full, part):
        name = made["FunctionName"]
        code, msg = _refusal(lambda n=name: lam.get_function(FunctionName=n))
        assert code == "ResourceNotFoundException", (
            f"GetFunction by plain name after its delete answered {code!r}"
        )
        assert msg.startswith("Function not found: arn:") and msg.endswith(f":function:{name}"), (
            f"GetFunction by plain name after its delete gave a message of {len(msg)} characters "
            "that does not name the missing function's ARN"
        )
        code, msg = _invoke_refused_eventually(lam, name)
        assert code == "ResourceNotFoundException", (
            f"Invoke by plain name after its delete answered {code!r}"
        )
        # An unqualified invoke resolves to $LATEST, which the message names.
        assert msg.startswith("Function not found: arn:") and msg.endswith(
            f":function:{name}:$LATEST"
        ), (
            f"Invoke by plain name after its delete gave a message of {len(msg)} characters "
            "that does not name the missing function's $LATEST ARN"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
