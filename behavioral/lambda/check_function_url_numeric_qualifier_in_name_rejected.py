"""function-url-numeric-qualifier-in-name-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'function-url-numeric-qualifier-in-name-rejected'
GROUP = 'function-url'
SERVICES = ['lambda']

_BODY = "def entry(event, context):\n    return {'statusCode': 200, 'body': 'url'}\n"


def _bundle() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as zf:
        zf.writestr("web.py", _BODY)
    return raw.getvalue()


def _guarded(remove, *not_found: str):
    """A teardown that raises on any failure other than ``not_found``."""

    def inner() -> None:
        try:
            remove()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return inner


def _rejection(call) -> tuple[str, str]:
    """Code and message ``call`` is refused with; raises if it is accepted."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"refusal expected, but AWS answered {resp!r}")


def _await_active(lam, name: str) -> None:
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg["State"] == "Active" and cfg.get("LastUpdateStatus", "Successful") == "Successful":
            return
        if cfg["State"] == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"function never became Active: {cfg['State']!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A function URL may target an alias named in FunctionName, but a qualifier of digits only
    (a version number) is refused there, and no URL config is created for that version.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-furl-")
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-furl-")
    ctx.on_cleanup(_guarded(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    for attempt in range(8):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role, Handler="web.entry",
                Code={"ZipFile": _bundle()}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("Lambda never accepted the freshly created execution role")
    _await_active(lam, fn)

    version = lam.publish_version(FunctionName=fn)["Version"]
    assert version == "1", f"the first published version is {version!r}, expected '1'"
    alias = "stable"
    lam.create_alias(FunctionName=fn, Name=alias, FunctionVersion=version)
    ctx.on_cleanup(_guarded(lambda: lam.delete_alias(FunctionName=fn, Name=alias),
                            "ResourceNotFoundException"))

    made = lam.create_function_url_config(FunctionName=f"{fn}:{alias}", AuthType="AWS_IAM")
    ctx.on_cleanup(_guarded(
        lambda: lam.delete_function_url_config(FunctionName=fn, Qualifier=alias),
        "ResourceNotFoundException"))
    expected_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:{alias}"
    assert made["FunctionArn"] == expected_arn and made["AuthType"] == "AWS_IAM", (
        f"the alias URL config reports {made['FunctionArn']!r} / {made['AuthType']!r}"
    )

    # A URL config wrongly made for the version goes with the function's own delete.
    numeric = f"{fn}:{version}"
    got = _rejection(lambda: lam.create_function_url_config(FunctionName=numeric,
                                                            AuthType="AWS_IAM"))
    pattern = (
        "(arn:(aws[a-zA-Z-]*)?:lambda:)?((eusc-)?[a-z]{2}((-gov)|(-iso([a-z]?)))?-[a-z]+-\\d{1}:)?"
        "(\\d{12}:)?(function:)?([a-zA-Z0-9-_]{1,64})(:((?!\\d+$)[0-9a-zA-Z-_]+))?"
    )
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{numeric}' at 'functionName' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {pattern}",
    )
    assert got == want, f"FunctionName with a version qualifier: expected {want!r}, got {got!r}"

    pages = lam.get_paginator("list_function_url_configs").paginate(FunctionName=fn)
    arns = sorted(c["FunctionArn"] for page in pages for c in page["FunctionUrlConfigs"])
    assert arns == [expected_arn], (
        f"after the refusal the function's URL configs target {len(arns)} ARN(s): "
        f"{[a.rsplit(':', 1)[-1] for a in arns]!r}, expected only the alias"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
