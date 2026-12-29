"""update-function-code-publish-to-latest-published-leaves-zip-function-unpublished."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-code-publish-to-latest-published-leaves-zip-function-unpublished"
GROUP = "versions"
SERVICES = ["lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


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


def _bundle(generation: str) -> bytes:
    """A one-file zip whose handler reports which code generation is deployed."""
    source = (
        "def handle(event, context):\n"
        f"    return {{'generation': {generation!r}, 'seed': event['seed'][::-1],\n"
        "            'version': context.function_version}\n"
    )
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr(zipfile.ZipInfo("main.py", date_time=(2026, 1, 1, 0, 0, 0)), source)
    return out.getvalue()


def _digest(blob: bytes) -> str:
    return base64.b64encode(hashlib.sha256(blob).digest()).decode()


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refused ``call``; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _create_when_role_is_assumable(lam, request: dict) -> dict:
    """CreateFunction, retried while a new role has not yet reached Lambda."""
    pause = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 12.0)
    raise AssertionError("CreateFunction retries exhausted")


def _invoke(lam, name: str, seed: str) -> dict:
    answer = lam.invoke(FunctionName=name, Payload=json.dumps({"seed": seed}).encode())
    assert answer["StatusCode"] == 200, f"Invoke answered status {answer['StatusCode']!r}"
    assert "FunctionError" not in answer, f"Invoke reported {answer.get('FunctionError')!r}"
    return json.loads(answer["Payload"].read())


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """On a zip function with no capacity provider, UpdateFunctionCode with PublishTo
    LATEST_PUBLISHED deploys the new code to $LATEST and publishes nothing: $LATEST.PUBLISHED
    stays not found.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    role = ctx.unique_name("sim2real-behav-ufcpt-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description="sim2real execution role with no permissions",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-behav-ufcpt-")
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    first = _bundle("first")
    _create_when_role_is_assumable(
        lam,
        {
            "FunctionName": name,
            "Runtime": "python3.13",
            "Handler": "main.handle",
            "Role": role_arn,
            "Code": {"ZipFile": first},
            "Tags": {"sim2real": CHECK},
        },
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    before = _invoke(lam, name, "abc123")
    assert before == {"generation": "first", "seed": "321cba", "version": "$LATEST"}, (
        f"the first deployment answered {before!r}"
    )

    second = _bundle("second")
    updated = lam.update_function_code(
        FunctionName=name, ZipFile=second, PublishTo="LATEST_PUBLISHED"
    )
    assert updated["Version"] == "$LATEST", f"the update reported version {updated['Version']!r}"
    assert updated["CodeSha256"] == _digest(second), (
        f"the update reported CodeSha256 {updated['CodeSha256']!r}, expected {_digest(second)!r}"
    )
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )

    after = _invoke(lam, name, "xyz789")
    assert after == {"generation": "second", "seed": "987zyx", "version": "$LATEST"}, (
        f"after the update the function answered {after!r}"
    )

    missing = _refusal(
        lambda: lam.get_function_configuration(FunctionName=name, Qualifier="$LATEST.PUBLISHED")
    )
    expected = (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}"
        ":$LATEST.PUBLISHED",
    )
    assert missing == expected, f"$LATEST.PUBLISHED read back as {missing!r}, expected {expected!r}"

    versions = set()
    for page in lam.get_paginator("list_versions_by_function").paginate(FunctionName=name):
        versions.update(v["Version"] for v in page["Versions"])
    assert versions == {"$LATEST"}, f"the function lists versions {sorted(versions)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
