"""function-url-cors-hundred-and-one-origins-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-url-cors-hundred-and-one-origins-rejected"
GROUP = "function-urls"
SERVICES = ["lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_SOURCE = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'ok'}\n"


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _create_function(lam, name: str, role_arn: str) -> None:
    # A new role takes a few seconds to become assumable by Lambda; nothing reports when.
    delay = 2.0
    for attempt in range(8):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            not_yet = exc.response["Error"].get("Message") == (
                "The role defined for the function cannot be assumed by Lambda."
            )
            if not not_yet or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)


def _length_message(origins: list[str]) -> str:
    return (
        f"1 validation error detected: Value '[{', '.join(origins)}]' at 'cors.allowOrigins' "
        "failed to satisfy constraint: Member must have length less than or equal to 100"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A function URL's CORS AllowOrigins holds at most 100 origins: 101 is refused on create and
    on update and leaves the URL as it was, while 100 and an empty list are stored as sent.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-urlcors-")
    fn = ctx.unique_name("sim2real-urlcors-")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))

    hundred = [f"https://o{i}.example.com" for i in range(100)]
    over = hundred + ["https://o100.example.com"]

    got = _refusal(
        lambda: lam.create_function_url_config(
            FunctionName=fn, AuthType="AWS_IAM", Cors={"AllowOrigins": over}
        )
    )
    want = ("ValidationException", _length_message(over))
    assert got == want, f"create with 101 origins: expected {want!r}, got {got!r}"
    got = _refusal(lambda: lam.get_function_url_config(FunctionName=fn))
    want = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert got == want, f"after the refused create the URL read gave {got!r}, expected {want!r}"

    lam.create_function_url_config(FunctionName=fn, AuthType="AWS_IAM", Cors={"AllowOrigins": hundred})
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_function_url_config(FunctionName=fn), "ResourceNotFoundException"
    ))
    stored = lam.get_function_url_config(FunctionName=fn)["Cors"].get("AllowOrigins", [])
    assert sorted(stored) == sorted(hundred), (
        f"100 origins were sent, the URL stores {len(stored)}: {stored[:3]!r}..."
    )

    got = _refusal(
        lambda: lam.update_function_url_config(FunctionName=fn, Cors={"AllowOrigins": over})
    )
    want = ("ValidationException", _length_message(over))
    assert got == want, f"update with 101 origins: expected {want!r}, got {got!r}"
    stored = lam.get_function_url_config(FunctionName=fn)["Cors"].get("AllowOrigins", [])
    assert sorted(stored) == sorted(hundred), (
        f"the refused update changed the stored origins to {len(stored)} entries"
    )

    lam.update_function_url_config(FunctionName=fn, Cors={"AllowOrigins": []})
    # An all-empty CORS block may be omitted from the read entirely.
    stored = lam.get_function_url_config(FunctionName=fn).get("Cors", {}).get("AllowOrigins", [])
    assert stored == [], f"an empty origin list was sent, the URL stores {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
