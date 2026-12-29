"""provisioned-concurrency-on-an-alias-to-an-already-provisioned-version-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "provisioned-concurrency-on-an-alias-to-an-already-provisioned-version-rejected"
GROUP = "concurrency"
SERVICES = ["lambda"]

_PC_READY_TIMEOUT_S = 600.0
_LOGS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_SOURCE = "def handler(event, context):\n    return {'served': context.function_version}\n"
_ALIAS = "front"
_NO_CONFIG = "No Provisioned Concurrency Config found for this function"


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _refusal(call) -> tuple:
    """(code, message) of the refused ``call``; an accepted call raises naming what it returned."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted where a refusal was expected: {out!r}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _until(read, done, *, timeout_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when ``timeout_s`` runs out."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {timeout_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _settled(lam, fn: str) -> None:
    cfg = _until(
        lambda: lam.get_function_configuration(FunctionName=fn),
        lambda c: c.get("State") != "Pending" and c.get("LastUpdateStatus") != "InProgress",
        timeout_s=120,
        what=f"function {fn} settling",
    )
    assert (cfg.get("State"), cfg.get("LastUpdateStatus")) == ("Active", "Successful"), (
        f"the function settled as {cfg.get('State')!r}/{cfg.get('LastUpdateStatus')!r}, "
        f"expected Active/Successful: {cfg.get('StateReason')!r}"
    )


def _create_function(lam, **kwargs) -> None:
    """CreateFunction, retried while Lambda still cannot assume the new role."""
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            assumable_later = (
                err.get("Code") == "InvalidParameterValueException"
                and "cannot be assumed by Lambda" in err.get("Message", "")
            )
            if not assumable_later or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 15.0))


def _pc_ready(lam, fn: str, qualifier: str, timeout_s: float) -> dict:
    def read():
        cfg = lam.get_provisioned_concurrency_config(FunctionName=fn, Qualifier=qualifier)
        assert cfg.get("Status") != "FAILED", f"provisioned concurrency failed: {cfg.get('StatusReason')!r}"
        return cfg

    return _until(read, lambda c: c.get("Status") == "READY", timeout_s=timeout_s,
                  what=f"provisioned concurrency READY on {qualifier}")


def _one_version(ctx, lam, iam, logs, fn: str) -> tuple:
    """This check's role and function with one published version."""
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    role_name = ctx.unique_name("sim2real-pcrev-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_LOGS_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_LOGS_POLICY), "NoSuchEntity"
    ))
    _create_function(
        lam,
        FunctionName=fn,
        Runtime="python3.12",
        Role=role_arn,
        Handler="app.handler",
        Code={"ZipFile": _zip()},
        MemorySize=128,
        Timeout=10,
        Environment={"Variables": {"BUILD": "one"}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    _settled(lam, fn)
    first = lam.publish_version(FunctionName=fn)["Version"]
    return first


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
    "plane:control",
)
def run(ctx) -> None:
    """An alias pointing to a version that holds its own provisioned concurrency cannot take a
    config too; once the version config is deleted, the alias accepts the same request.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/provisioned-concurrency.html
    """
    lam = ctx.client("lambda")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    ready_s = max(60.0, min(_PC_READY_TIMEOUT_S, (left - 180.0) / 2))

    fn = ctx.unique_name("sim2real-pcrev-")
    version = _one_version(ctx, lam, ctx.client("iam"), ctx.client("logs"), fn)

    lam.put_provisioned_concurrency_config(
        FunctionName=fn, Qualifier=version, ProvisionedConcurrentExecutions=1
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_provisioned_concurrency_config(FunctionName=fn, Qualifier=version),
        "ProvisionedConcurrencyConfigNotFoundException",
        "ResourceNotFoundException",
    ))
    ready = _pc_ready(lam, fn, version, ready_s)
    assert ready["AllocatedProvisionedConcurrentExecutions"] == 1, (
        f"the version allocated {ready['AllocatedProvisionedConcurrentExecutions']!r}, expected 1"
    )

    lam.create_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion=version)
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_provisioned_concurrency_config(FunctionName=fn, Qualifier=_ALIAS),
        "ProvisionedConcurrencyConfigNotFoundException",
        "ResourceNotFoundException",
    ))
    refused = _refusal(lambda: lam.put_provisioned_concurrency_config(
        FunctionName=fn, Qualifier=_ALIAS, ProvisionedConcurrentExecutions=1
    ))
    assert refused == ("ResourceConflictException", "Alias can't be used for Provisioned Concurrency configuration on an already Provisioned version"), f"provisioned concurrency on the alias answered {refused!r}"

    missing = _refusal(lambda: lam.get_provisioned_concurrency_config(FunctionName=fn, Qualifier=_ALIAS))
    assert missing == ("ProvisionedConcurrencyConfigNotFoundException", _NO_CONFIG), (
        f"after the refusal the alias config read answered {missing!r}"
    )
    listed = lam.list_provisioned_concurrency_configs(FunctionName=fn)["ProvisionedConcurrencyConfigs"]
    suffixes = sorted(c["FunctionArn"].rsplit(":", 1)[-1] for c in listed)
    assert suffixes == [version], f"after the refusal the configs listed are on {suffixes!r}"

    lam.delete_provisioned_concurrency_config(FunctionName=fn, Qualifier=version)
    _until(
        lambda: lam.list_provisioned_concurrency_configs(FunctionName=fn)["ProvisionedConcurrencyConfigs"],
        lambda configs: configs == [],
        timeout_s=120,
        what="the version config leaving the function's list",
    )

    accepted = lam.put_provisioned_concurrency_config(
        FunctionName=fn, Qualifier=_ALIAS, ProvisionedConcurrentExecutions=1
    )
    assert accepted["RequestedProvisionedConcurrentExecutions"] == 1, (
        f"the alias request was recorded as {accepted!r}"
    )
    on_alias = _pc_ready(lam, fn, _ALIAS, ready_s)
    assert on_alias["AllocatedProvisionedConcurrentExecutions"] == 1, (
        f"the alias allocated {on_alias['AllocatedProvisionedConcurrentExecutions']!r}, expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
