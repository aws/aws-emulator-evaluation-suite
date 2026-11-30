"""create-alias-routing-weight-version-key-over-length-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alias-routing-weight-version-key-over-length-rejected"
GROUP = "alias-routing"
SERVICES = ["lambda"]

_HANDLER_SOURCE = "def handler(event, context):\n    return {'served_by': context.function_version}\n"
_ASSUME_FAILS = "The role defined for the function cannot be assumed by Lambda."


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("app.py", _HANDLER_SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {outcome!r}")


def _own_role(ctx) -> str:
    """An execution role trusted by Lambda with no permissions attached."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-awk-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_once_role_is_usable(lam, request: dict) -> dict:
    """CreateFunction, retried with backoff only while the new role is not yet assumable."""
    pause = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err["Message"] != _ASSUME_FAILS:
                raise
            if attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.6, 15.0)
    raise AssertionError("unreachable")


def _alias_names(lam, fn: str) -> set:
    names = set()
    for page in lam.get_paginator("list_aliases").paginate(FunctionName=fn):
        names.update(item["Name"] for item in page["Aliases"])
    return names


_KEY_RULES = (
    "Map keys must satisfy constraint: [Member must have length less than or equal to 1024, "
    "Member must have length greater than or equal to 1, Member must satisfy regular expression "
    "pattern: [0-9]+]"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateAlias refuses a routing-weight version key longer than 1024 or empty before resolving
    it, while a 1024-digit key reaches version lookup and a real version key is stored as sent.
    """
    lam = ctx.client("lambda")
    # The empty key is below the model's minimum, which the SDK would otherwise refuse locally.
    unchecked = ctx.client("lambda", config=Config(parameter_validation=False))
    role_arn = _own_role(ctx)

    fn = ctx.unique_name("sim2real-awk-fn-")
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    first = _create_once_role_is_usable(lam, {
        "FunctionName": fn,
        "Runtime": "python3.13",
        "Handler": "app.handler",
        "Role": role_arn,
        "Code": {"ZipFile": _package()},
        "Publish": True,
        "Tags": {"sim2real": CHECK},
    })
    assert first["Version"] == "1", f"the publishing create reported version {first['Version']!r}"
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})
    lam.update_function_configuration(FunctionName=fn, Description="sim2real routed version")
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})
    second = lam.publish_version(FunctionName=fn)["Version"]
    assert second == "2", f"the second publish reported version {second!r}"

    def alias_with_key(name: str, key: str) -> dict:
        return unchecked.create_alias(
            FunctionName=fn,
            Name=name,
            FunctionVersion="1",
            RoutingConfig={"AdditionalVersionWeights": {key: 0.3}},
        )

    def removal(name: str):
        return _teardown(
            lambda: lam.delete_alias(FunctionName=fn, Name=name), "ResourceNotFoundException"
        )

    routed = ctx.unique_name("routed-")
    ctx.on_cleanup(removal(routed))
    alias_with_key(routed, "2")
    weights = lam.get_alias(FunctionName=fn, Name=routed)["RoutingConfig"]["AdditionalVersionWeights"]
    assert weights == {"2": 0.3}, f"GetAlias returned weights {weights!r}"

    long_key = "9" * 1025
    too_long = ctx.unique_name("long-")
    ctx.on_cleanup(removal(too_long))
    got = _refusal(lambda: alias_with_key(too_long, long_key))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{{{long_key}=0.3}}' at "
        f"'routingConfig.additionalVersionWeights' failed to satisfy constraint: {_KEY_RULES}",
    )
    assert got == expected, f"a {len(long_key)}-digit key answered {got!r}"

    empty = ctx.unique_name("empty-")
    ctx.on_cleanup(removal(empty))
    got = _refusal(lambda: alias_with_key(empty, ""))
    expected = (
        "ValidationException",
        "1 validation error detected: Value '{=0.3}' at 'routingConfig.additionalVersionWeights' "
        f"failed to satisfy constraint: {_KEY_RULES}",
    )
    assert got == expected, f"an empty key answered {got!r}"

    # At exactly 1024 digits the key is valid in form, so the refusal is the missing version.
    edge_key = "9" * 1024
    edge = ctx.unique_name("edge-")
    ctx.on_cleanup(removal(edge))
    got = _refusal(lambda: alias_with_key(edge, edge_key))
    expected = (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:{edge_key}",
    )
    assert got == expected, f"a {len(edge_key)}-digit key answered {got[0]!r} ({len(got[1])} chars)"

    names = _alias_names(lam, fn)
    assert names == {routed}, f"ListAliases shows {len(names)} alias(es); only the control may exist"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
