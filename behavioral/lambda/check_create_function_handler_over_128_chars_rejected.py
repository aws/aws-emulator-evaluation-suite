"""create-function-handler-over-128-chars-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-handler-over-128-chars-rejected"
GROUP = "handler-bounds"
SERVICES = ["lambda"]

_RUNTIME = "python3.13"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _package(module: str) -> bytes:
    """A zip holding one module whose ``entry`` echoes the event's ``probe`` field."""
    src = "def entry(event, context):\n    return {'echo': event.get('probe')}\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{module}.py", src)
    return buf.getvalue()


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _undo(fn, *gone_codes):
    """Run a delete; only the resource's own not-found codes count as already gone."""
    def runner():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return runner


def _reap_log_group(logs, name, reads=3, pause_s=5.0, budget_s=120.0):
    """Delete the log group until several consecutive reads find it absent; raise otherwise."""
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(pause_s)


def _create(lam, **kwargs):
    """CreateFunction, retrying only while the new execution role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the execution role never became assumable by Lambda")


def _wait_active(lam, name):
    for _ in range(40):
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        assert state == "Pending", f"function {name!r} reached state {state!r}, not Active"
        time.sleep(1)
    raise AssertionError(f"function {name!r} never left Pending")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateFunction refuses a 129-character Handler and an empty one and creates nothing, while a
    128-character handler naming a real module is stored verbatim and is the entry point Invoke runs.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-hdl-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    # 122-character module + ".entry" makes the handler exactly 128 characters.
    module = "h" * 122
    handler_128 = f"{module}.entry"
    handler_129 = f"{module}x.entry"
    assert (len(handler_128), len(handler_129)) == (128, 129)
    package = _package(module)

    refused_name = ctx.unique_name("sim2real-hdl-long-")
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=refused_name),
                         "ResourceNotFoundException"))
    got = _refusal(lambda: lam.create_function(
        FunctionName=refused_name, Runtime=_RUNTIME, Role=role_arn, Handler=handler_129,
        Code={"ZipFile": package}, Tags={"sim2real": CHECK},
    ))
    want = ("ValidationException",
            f"1 validation error detected: Value '{handler_129}' at 'handler' failed to satisfy "
            "constraint: Member must have length less than or equal to 128")
    assert got == want, f"a 129-character Handler gave {got!r}, expected {want!r}"
    absent = _refusal(lambda: lam.get_function(FunctionName=refused_name))
    assert absent[0] == "ResourceNotFoundException", (
        f"the refused create left something behind: GetFunction answered {absent!r}"
    )

    # An empty handler satisfies the 0-character length floor but not the non-blank pattern.
    blank = _refusal(lambda: lam.create_function(
        FunctionName=refused_name, Runtime=_RUNTIME, Role=role_arn, Handler="",
        Code={"ZipFile": package}, Tags={"sim2real": CHECK},
    ))
    want_blank = ("ValidationException",
                  "1 validation error detected: Value '' at 'handler' failed to satisfy "
                  "constraint: Member must satisfy regular expression pattern: [^\\s]+")
    assert blank == want_blank, f"an empty Handler gave {blank!r}, expected {want_blank!r}"
    absent = _refusal(lambda: lam.get_function(FunctionName=refused_name))
    assert absent[0] == "ResourceNotFoundException", (
        f"the refused empty-handler create left something behind: GetFunction answered {absent!r}"
    )

    name = ctx.unique_name("sim2real-hdl-max-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    _create(lam, FunctionName=name, Runtime=_RUNTIME, Role=role_arn, Handler=handler_128,
            Code={"ZipFile": package}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=name),
                         "ResourceNotFoundException"))
    _wait_active(lam, name)

    stored = lam.get_function_configuration(FunctionName=name)["Handler"]
    assert stored == handler_128, f"stored Handler is {stored!r} ({len(stored)} chars), not the one sent"

    out = lam.invoke(FunctionName=name, Payload=json.dumps({"probe": "edge-128"}).encode())
    body = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"the 128-character handler failed to run: {body!r}"
    assert body == {"echo": "edge-128"}, f"Invoke through the 128-character handler returned {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
