"""one-letter-environment-key-rejected-two-letter-neighbour-served."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "one-letter-environment-key-rejected-two-letter-neighbour-served"
GROUP = "configuration"
SERVICES = ["lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}

_SOURCE = (
    "import os\n"
    "\n"
    "def handler(event, context):\n"
    "    return {name: os.environ.get(name) for name in ('Q', 'QZ')}\n"
)


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("keys.py", _SOURCE)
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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    delay = 1.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn()`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


def _read_keys(lam, fn: str) -> dict:
    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = resp["Payload"].read()
    assert "FunctionError" not in resp, f"the probe handler failed: {body!r}"
    return json.loads(body)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An environment variable key must be at least two characters: a one-letter key is refused,
    while its two-letter neighbour stays stored and read by the handler, untouched by the refusal.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    role_name = ctx.unique_name("sim2real-envkey-role-")
    fn = ctx.unique_name("sim2real-envkey-fn-")
    mark = fn[::-1]
    log_group = f"/aws/lambda/{fn}"

    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="own-log-group",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": [
                    f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{log_group}",
                    f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{log_group}:*",
                ],
            }],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="own-log-group"),
        "NoSuchEntity",
    ))
    # The check owns the group and the role cannot create one, so a late log flush
    # after teardown has no way to bring the group back.
    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _reap_log_group(logs, log_group))

    _create_function(
        lam,
        FunctionName=fn,
        Runtime="python3.13",
        Role=role_arn,
        Handler="keys.handler",
        Code={"ZipFile": _zip_bytes()},
        Environment={"Variables": {"QZ": mark}},
        Timeout=10,
        MemorySize=128,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )

    seen = _read_keys(lam, fn)
    assert seen == {"Q": None, "QZ": mark}, (
        f"the two-letter key was not served as configured; the handler read {seen!r}"
    )

    got = _refusal(
        lambda: lam.update_function_configuration(
            FunctionName=fn, Environment={"Variables": {"Q": mark}}
        )
    )
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'environment.variables' failed to satisfy "
        "constraint: Map keys must satisfy constraint: [Member must satisfy regular expression "
        "pattern: [a-zA-Z]([a-zA-Z0-9_])+]",
    ), f"a one-letter key was answered with {got!r}"

    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    stored = lam.get_function_configuration(FunctionName=fn)["Environment"]["Variables"]
    assert stored == {"QZ": mark}, (
        f"after the refused update the configured variables are {sorted(stored)!r}, expected only QZ"
    )
    seen = _read_keys(lam, fn)
    assert seen == {"Q": None, "QZ": mark}, (
        f"after the refused update the handler read {seen!r}; the one-letter key must not reach it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
