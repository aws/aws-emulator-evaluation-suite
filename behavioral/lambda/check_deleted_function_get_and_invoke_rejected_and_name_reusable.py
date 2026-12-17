"""deleted-function-get-and-invoke-rejected-and-name-reusable."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-function-get-and-invoke-rejected-and-name-reusable"
GROUP = "lifecycle"
SERVICES = ["lambda"]

_TRUST_DOC = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _archive(marker: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("h.py", f"def handler(event, context):\n    return {marker!r}\n")
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """Run ``undo()`` and re-raise every error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {result!r}")


def _deploy(lam, name: str, role_arn: str, marker: str) -> str:
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="h.handler",
                Code={"ZipFile": _archive(marker)}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and "assume" in msg:
                time.sleep(min(2 ** attempt, 10))
                continue
            raise
    else:
        raise AssertionError("the execution role never became assumable by Lambda")
    deadline = time.monotonic() + 180
    while lam.get_function_configuration(FunctionName=name)["State"] != "Active":
        assert time.monotonic() < deadline, "function did not reach Active within 180 s"
        time.sleep(2)
    return arn


def _invoke_refused(lam, name: str) -> tuple[str, str]:
    """Invoke $LATEST until it is refused: the invoke path may serve a deleted function briefly."""
    deadline = time.monotonic() + 60
    while True:
        try:
            lam.invoke(FunctionName=name, Qualifier="$LATEST", Payload=b"{}")
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        assert time.monotonic() < deadline, "Invoke still ran the deleted function after 60 s"
        time.sleep(2)


def _check_not_found(call: str, refusal: tuple[str, str], arn_suffix: str) -> None:
    """The refusal is ResourceNotFoundException naming an ARN that ends in ``arn_suffix``."""
    code, message = refusal
    assert code == "ResourceNotFoundException", (
        f"{call} after delete answered {code!r}, expected ResourceNotFoundException"
    )
    assert message.startswith("Function not found: arn:aws:lambda:"), (
        f"{call} after delete did not report the function not found: {message!r}"
    )
    assert message.endswith(arn_suffix), (
        f"{call} after delete did not name the deleted function's ARN: {message!r}"
    )


def _answer(lam, name: str) -> str:
    out = lam.invoke(FunctionName=name, Payload=b"{}")
    assert "FunctionError" not in out, f"invoke raised {out.get('FunctionError')!r}"
    return json.loads(out["Payload"].read())


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """After DeleteFunction, GetFunction by name and by ARN and Invoke answer
    ResourceNotFoundException, and the freed name takes a new function that runs the new code.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-delfn-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST_DOC),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-delfn-")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    arn = _deploy(lam, name, role_arn, "first")
    assert _answer(lam, name) == "first", "the first deployment did not run its own code"
    assert lam.get_function(FunctionName=arn)["Configuration"]["FunctionName"] == name, (
        "GetFunction by ARN did not resolve the live function"
    )

    lam.delete_function(FunctionName=name)
    # The message names the function's ARN; its account and Region part is not graded.
    _check_not_found("GetFunction by name", _refusal(lambda: lam.get_function(FunctionName=name)),
                     f":function:{name}")
    _check_not_found("GetFunction by ARN", _refusal(lambda: lam.get_function(FunctionName=arn)),
                     f":function:{name}")
    _check_not_found("Invoke of $LATEST", _invoke_refused(lam, name), f":function:{name}:$LATEST")

    _deploy(lam, name, role_arn, "second")
    assert _answer(lam, name) == "second", "the reused name did not run the new code"
    versions = lam.list_versions_by_function(FunctionName=name)["Versions"]
    assert [v["Version"] for v in versions] == ["$LATEST"], (
        f"the recreated function inherited versions {[v['Version'] for v in versions]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
