"""function-url-numeric-version-qualifier-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-url-numeric-version-qualifier-rejected"
GROUP = "function-url"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _make_function(ctx, lam, iam) -> str:
    """A zip function on its own role; the role's first use may lag IAM, so creation retries."""
    role = ctx.unique_name("sim2real-urlq-role-")
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-urlq-fn-")
    for attempt in range(8):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "role" not in msg:
                raise
            if attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return name


def _url_targets(lam, name: str) -> list[str]:
    out: list[str] = []
    marker = None
    while True:
        kwargs = {"FunctionName": name}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_function_url_configs(**kwargs)
        out.extend(cfg["FunctionArn"] for cfg in page["FunctionUrlConfigs"])
        marker = page.get("NextMarker")
        if not marker:
            return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A function URL cannot sit on a numbered version: a digits-only qualifier is refused and no
    URL exists for it, while an alias pointing at that same version takes one.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    name = _make_function(ctx, lam, iam)

    version = lam.publish_version(FunctionName=name)["Version"]
    assert version.isdigit(), f"PublishVersion returned version {version!r}, expected digits"
    alias = "blue"
    lam.create_alias(FunctionName=name, Name=alias, FunctionVersion=version)
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=name, Name=alias),
                             "ResourceNotFoundException"))

    got = _refusal(lambda: lam.create_function_url_config(
        FunctionName=name, Qualifier=version, AuthType="AWS_IAM"))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{version}' at 'qualifier' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: "
        "((?!^\\d+$)^[0-9a-zA-Z-_]+$)",
    )
    assert got == want, f"numeric qualifier answered {got!r}, expected {want!r}"
    assert _url_targets(lam, name) == [], (
        f"a URL exists after the refused create: {len(_url_targets(lam, name))} config(s)"
    )

    made = lam.create_function_url_config(FunctionName=name, Qualifier=alias, AuthType="AWS_IAM")
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_function_url_config(FunctionName=name, Qualifier=alias),
        "ResourceNotFoundException"))
    expected_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}:{alias}"
    assert made["FunctionArn"] == expected_arn, (
        f"alias URL was created for {made['FunctionArn'].rsplit(':', 1)[-1]!r}, expected {alias!r}"
    )
    assert made["AuthType"] == "AWS_IAM", f"alias URL AuthType is {made['AuthType']!r}"

    read = lam.get_function_url_config(FunctionName=name, Qualifier=alias)
    assert read["FunctionUrl"] == made["FunctionUrl"], "GetFunctionUrlConfig names a different URL"
    targets = _url_targets(lam, name)
    assert targets == [expected_arn], (
        f"ListFunctionUrlConfigs lists {len(targets)} config(s) with qualifiers "
        f"{[t.rsplit(':', 1)[-1] for t in targets]!r}, expected only {alias!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
