"""image-package-type-with-zip-code-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "image-package-type-with-zip-code-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_SOURCE = (
    "def handler(event, context):\n"
    "    return {'doubled': event['n'] * 2}\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-pkgtype-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_with_role_retry(lam, kwargs: dict) -> dict:
    """CreateFunction, retrying only while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidParameterValueException" and "assume" in err.get("Message", ""):
                time.sleep(min(2 ** attempt, 10))
                continue
            raise
    raise AssertionError("the execution role never became assumable by Lambda")


def _wait_active(lam, name: str) -> dict:
    deadline = time.monotonic() + 180
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg["State"] == "Active":
            return cfg
        assert cfg["State"] != "Failed", f"function reached Failed: {cfg.get('StateReasonCode')!r}"
        assert time.monotonic() < deadline, f"function still {cfg['State']!r} after 180 s"
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction refuses PackageType Image with .zip code and creates nothing; the same
    request without PackageType makes a Zip function that runs the uploaded code.
    """
    lam = ctx.client("lambda")
    role_arn = _make_role(ctx)
    name = ctx.unique_name("sim2real-pkgtype-")
    request = {
        "FunctionName": name,
        "Runtime": "python3.13",
        "Role": role_arn,
        "Handler": "app.handler",
        "Code": {"ZipFile": _package()},
        "Tags": {"sim2real": CHECK},
    }

    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    # An image function carries no Runtime or Handler, so only the zip code is out of place.
    image_request = {k: v for k, v in request.items() if k not in ("Runtime", "Handler")}
    code, message = _refusal(
        lambda: _create_with_role_retry(lam, {**image_request, "PackageType": "Image"}))
    assert (code, message) == (
        "InvalidParameterValueException",
        "ImageUri is required.",
    ), f"Image package with zip code gave {(code, message)!r}"

    gone, gone_msg = _refusal(lambda: lam.get_function(FunctionName=name))
    assert gone == "ResourceNotFoundException", (
        f"the refused create left a function behind: GetFunction answered {gone!r} {gone_msg!r}"
    )

    created = _create_with_role_retry(lam, request)
    assert created["PackageType"] == "Zip", (
        f"a zip upload without PackageType was stored as {created.get('PackageType')!r}"
    )
    cfg = _wait_active(lam, name)
    assert cfg["PackageType"] == "Zip", f"GetFunctionConfiguration PackageType {cfg['PackageType']!r}"

    out = lam.invoke(FunctionName=name, Payload=json.dumps({"n": 21}).encode())
    assert "FunctionError" not in out, f"invoke raised: {out.get('FunctionError')!r}"
    body = json.loads(out["Payload"].read())
    assert body == {"doubled": 42}, f"the uploaded handler answered {body!r}, expected doubled 42"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
