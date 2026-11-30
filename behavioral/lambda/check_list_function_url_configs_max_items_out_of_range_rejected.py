"""list-function-url-configs-max-items-out-of-range-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-function-url-configs-max-items-out-of-range-rejected"
GROUP = "function-url"
SERVICES = ["lambda"]

_HANDLER = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'ok'}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    return buf.getvalue()


def _make_function(ctx, lam, iam, name: str) -> None:
    """A python function behind a fresh execution role; role deleted after the function."""
    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    code = _package()
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role, Handler="app.handler",
                Code={"ZipFile": code}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListFunctionUrlConfigs refuses a MaxItems of 0 or 51 and pages one URL per page at
    MaxItems=1, while MaxItems=50 returns both of the function's URL configs on one page.
    """
    lam = ctx.client("lambda")
    # The SDK refuses MaxItems below 1 before sending; the service's own answer is the subject.
    raw = ctx.client("lambda", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-urllist-")
    _make_function(ctx, lam, iam, name)

    alias = "live"
    lam.create_alias(FunctionName=name, Name=alias, FunctionVersion="$LATEST")
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=name, Name=alias),
                             "ResourceNotFoundException"))
    urls = {}
    for qualifier in (None, alias):
        extra = {"Qualifier": qualifier} if qualifier else {}
        made = lam.create_function_url_config(FunctionName=name, AuthType="AWS_IAM", **extra)
        ctx.on_cleanup(_teardown(
            lambda q=extra: lam.delete_function_url_config(FunctionName=name, **q),
            "ResourceNotFoundException"))
        urls[made["FunctionArn"]] = made["FunctionUrl"]
    assert len(urls) == 2, f"two URL configs were expected on distinct ARNs, got {len(urls)}"

    for bad, bound in ((0, "greater than or equal to 1"), (51, "less than or equal to 50")):
        got = _refusal(lambda b=bad: raw.list_function_url_configs(FunctionName=name, MaxItems=b))
        assert got == (
            "ValidationException",
            f"1 validation error detected: Value '{bad}' at 'maxItems' failed to satisfy "
            f"constraint: Member must have value {bound}",
        ), (
            f"MaxItems={bad} was answered {got!r}"
        )

    full = lam.list_function_url_configs(FunctionName=name, MaxItems=50)
    listed = {c["FunctionArn"]: c["FunctionUrl"] for c in full["FunctionUrlConfigs"]}
    assert listed == urls, f"MaxItems=50 listed {sorted(listed)!r}, expected {sorted(urls)!r}"
    assert "NextMarker" not in full, f"a complete page still carried NextMarker {full.get('NextMarker')!r}"

    first = lam.list_function_url_configs(FunctionName=name, MaxItems=1)
    assert len(first["FunctionUrlConfigs"]) == 1, (
        f"MaxItems=1 returned {len(first['FunctionUrlConfigs'])} configs"
    )
    assert first.get("NextMarker"), "MaxItems=1 over two URL configs returned no NextMarker"
    second = lam.list_function_url_configs(FunctionName=name, MaxItems=1, Marker=first["NextMarker"])
    paged = {c["FunctionArn"] for c in first["FunctionUrlConfigs"] + second["FunctionUrlConfigs"]}
    assert paged == set(urls), f"two pages of one listed {sorted(paged)!r}, expected {sorted(urls)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
