"""function-url-cors-allow-headers-over-100-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-url-cors-allow-headers-over-100-rejected"
GROUP = "function-url-cors-bounds"
SERVICES = ["lambda"]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("svc.py", "def go(event, context):\n    return {'statusCode': 204}\n")
    return buf.getvalue()


def _refused(fn):
    """Return the refused call's ``(code, message)``; raise if the call went through."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call should have been refused; it returned {result!r}")


def _cleanup(fn, *gone_codes):
    """Wrap a delete so it raises on every failure but the resource's own not-found codes."""
    def go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return go


def _new_function(lam, name, role_arn):
    """CreateFunction with a bounded wait for the fresh role to become assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="svc.go",
                Code={"ZipFile": _archive()}, Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the execution role was never accepted by CreateFunction")


def _headers(count: int) -> list[str]:
    return [f"x-probe-{i:03d}" for i in range(count)]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A function URL's Cors.AllowHeaders takes 0 to 100 entries: 101 is refused and no URL is
    made, 100 are stored in order, and an empty list then replaces them.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-urlh-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-urlh-fn-")
    _new_function(lam, name, role_arn)
    ctx.on_cleanup(_cleanup(lambda: lam.delete_function(FunctionName=name),
                            "ResourceNotFoundException"))
    ctx.on_cleanup(_cleanup(lambda: lam.delete_function_url_config(FunctionName=name),
                            "ResourceNotFoundException"))

    cors = {"AllowOrigins": ["https://app.example.com"], "AllowMethods": ["GET"]}

    got = _refused(lambda: lam.create_function_url_config(
        FunctionName=name, AuthType="AWS_IAM", Cors={**cors, "AllowHeaders": _headers(101)},
    ))
    listed = ", ".join(_headers(101))
    want = ("ValidationException",
            f"1 validation error detected: Value '[{listed}]' at 'cors.allowHeaders' failed to "
            "satisfy constraint: Member must have length less than or equal to 100")
    assert got == want, f"101 AllowHeaders gave {got!r}, expected {want!r}"
    absent = _refused(lambda: lam.get_function_url_config(FunctionName=name))
    assert absent[0] == "ResourceNotFoundException", (
        f"the refused create must leave no URL config; GetFunctionUrlConfig gave {absent!r}"
    )

    made = lam.create_function_url_config(
        FunctionName=name, AuthType="AWS_IAM", Cors={**cors, "AllowHeaders": _headers(100)},
    )
    assert made["AuthType"] == "AWS_IAM", f"the URL was created with AuthType {made['AuthType']!r}"

    stored = lam.get_function_url_config(FunctionName=name)["Cors"]["AllowHeaders"]
    assert stored == _headers(100), (
        f"GetFunctionUrlConfig holds {len(stored)} AllowHeaders, first {stored[:3]!r}; "
        "expected the 100 sent, in order"
    )

    lam.update_function_url_config(FunctionName=name, Cors={**cors, "AllowHeaders": []})
    emptied = lam.get_function_url_config(FunctionName=name)["Cors"]
    assert emptied.get("AllowHeaders", []) == [], (
        f"after an update to an empty AllowHeaders the URL still lists {emptied.get('AllowHeaders')!r}"
    )
    assert emptied["AllowOrigins"] == cors["AllowOrigins"], (
        f"the update dropped AllowOrigins: {emptied!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
