"""create-alias-routing-weight-above-one-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alias-routing-weight-above-one-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_SOURCE = "def handler(event, context):\n    return {'build': %r}\n"


def _package(source: str) -> bytes:
    """A zip archive holding ``source`` as ``main.py``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        entry = zipfile.ZipInfo("main.py", date_time=(2021, 6, 1, 0, 0, 0))
        entry.external_attr = 0o644 << 16
        archive.writestr(entry, source)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_function(lam, name: str):
    """Delete function ``name`` and wait until a read no longer finds it."""

    def undo() -> None:
        try:
            lam.delete_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        deadline = time.monotonic() + 30
        while True:
            try:
                lam.get_function(FunctionName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"function {name} still readable 30 s after its delete")
            time.sleep(3)

    return undo


def _create_with_fresh_role(lam, **kwargs):
    """CreateFunction, waiting out the window in which a new role is not yet assumable."""
    pause = 2.0
    for _ in range(9):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidParameterValueException" and "cannot be assumed" in err["Message"]:
                time.sleep(pause)
                pause = min(pause * 2, 16.0)
                continue
            raise
    raise AssertionError("the new execution role never became assumable by Lambda")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 3.0,
                    budget_s: float = 40.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s} s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _publish(lam, fn: str, build: str) -> str:
    """Load code returning ``build`` and publish it, returning the new version number."""
    lam.update_function_code(FunctionName=fn, ZipFile=_package(_SOURCE % build))
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return lam.publish_version(FunctionName=fn)["Version"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateAlias refuses an additional-version weight of 1.01, above the 0.0-1.0 range, creating
    no alias; a weight of exactly 1.0 is accepted and sends every invoke to the weighted version.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-aliaswt-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-aliaswt-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    ctx.on_cleanup(_remove_function(lam, fn))
    _create_with_fresh_role(
        lam,
        FunctionName=fn,
        Runtime="python3.13",
        Role=role_arn,
        Handler="main.handler",
        Code={"ZipFile": _package(_SOURCE % "first")},
        Tags={"sim2real": CHECK},
    )
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    v1 = lam.publish_version(FunctionName=fn)["Version"]
    v2 = _publish(lam, fn, "second")
    assert v1 != v2, f"both publishes returned version {v1!r}"

    full = "full"
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=fn, Name=full), "ResourceNotFoundException"))
    lam.create_alias(
        FunctionName=fn, Name=full, FunctionVersion=v1,
        RoutingConfig={"AdditionalVersionWeights": {v2: 1.0}},
    )
    stored = lam.get_alias(FunctionName=fn, Name=full)
    assert stored["RoutingConfig"]["AdditionalVersionWeights"] == {v2: 1.0}, stored.get("RoutingConfig")
    for i in range(5):
        resp = lam.invoke(FunctionName=fn, Qualifier=full, Payload=b"{}")
        body = json.loads(resp["Payload"].read())
        assert (resp["ExecutedVersion"], body) == (v2, {"build": "second"}), (
            f"invoke {i} of an alias weighting version {v2} at 1.0 ran version "
            f"{resp['ExecutedVersion']!r} returning {body!r}"
        )

    over = "over"
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=fn, Name=over), "ResourceNotFoundException"))
    got = _refusal(lambda: lam.create_alias(
        FunctionName=fn, Name=over, FunctionVersion=v1,
        RoutingConfig={"AdditionalVersionWeights": {v2: 1.01}},
    ))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{{{v2}=1.01}}' at 'routingConfig.additionalVersionWeights' "
        "failed to satisfy constraint: Map value must satisfy constraint: [Member must have value "
        "less than or equal to 1.0, Member must have value greater than or equal to 0.0, Member "
        "must not be null]",
    ), f"a weight of 1.01 was refused with {got!r}"

    missing = _refusal(lambda: lam.get_alias(FunctionName=fn, Name=over))
    assert missing == (
        "ResourceNotFoundException",
        f"Cannot find alias arn: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:{over}",
    ), f"the refused alias is readable: {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
