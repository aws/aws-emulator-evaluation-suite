"""empty-environment-variables-map-clears-what-the-handler-reads."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "empty-environment-variables-map-clears-what-the-handler-reads"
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
    "    return {'present': 'SEEN_MARK' in os.environ, 'value': os.environ.get('SEEN_MARK')}\n"
)


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("env_probe.py", _SOURCE)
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


def _what_handler_sees(lam, fn: str) -> dict:
    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = resp["Payload"].read()
    assert "FunctionError" not in resp, f"the probe handler failed: {body!r}"
    return json.loads(body)


def _settle(lam, fn: str) -> None:
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An update that omits Environment leaves the variables the handler reads in place, and an
    update with an empty Variables map removes them from the configuration and the runtime.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    role_name = ctx.unique_name("sim2real-envclr-role-")
    fn = ctx.unique_name("sim2real-envclr-fn-")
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
        Handler="env_probe.handler",
        Code={"ZipFile": _zip_bytes()},
        Environment={"Variables": {"SEEN_MARK": mark}},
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

    seen = _what_handler_sees(lam, fn)
    assert seen == {"present": True, "value": mark}, (
        f"after create the handler read {seen!r}, expected the configured SEEN_MARK value"
    )

    lam.update_function_configuration(FunctionName=fn, Description="environment omitted")
    _settle(lam, fn)
    kept = lam.get_function_configuration(FunctionName=fn)
    assert kept["Description"] == "environment omitted", (
        f"the description update did not land: {kept['Description']!r}"
    )
    assert kept["Environment"]["Variables"] == {"SEEN_MARK": mark}, (
        f"an update without Environment changed the variables to {kept['Environment']!r}"
    )
    seen = _what_handler_sees(lam, fn)
    assert seen == {"present": True, "value": mark}, (
        f"after an update that omitted Environment the handler read {seen!r}"
    )

    lam.update_function_configuration(FunctionName=fn, Environment={"Variables": {}})
    _settle(lam, fn)
    cleared = lam.get_function_configuration(FunctionName=fn)
    remaining = cleared.get("Environment", {}).get("Variables", {})
    assert not remaining, f"an empty Variables map left {sorted(remaining)!r} configured"
    seen = _what_handler_sees(lam, fn)
    assert seen == {"present": False, "value": None}, (
        f"after the variables were cleared the handler still read {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
