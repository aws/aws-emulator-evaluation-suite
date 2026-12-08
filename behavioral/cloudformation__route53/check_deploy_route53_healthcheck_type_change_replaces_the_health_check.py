"""deploy-route53-healthcheck-type-change-replaces-the-health-check."""
from __future__ import annotations

import io
import json
import time
import zipfile
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53-healthcheck-type-change-replaces-the-health-check"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53"]

_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_HANDLER = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'up'}\n"


def _budget(ctx, default_s: float) -> float:
    """Seconds a wait may take: the runner's remaining time when it has one, else ``default_s``."""
    left = ctx.time_left()
    if left is None:
        return default_s
    return max(30.0, min(default_s, left - 60.0))


def _settle(cfn, stack_id: str, budget_s: float) -> str:
    """Poll the stack by id until its status is settled; raise if it is not within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and require DELETE_COMPLETE; a stack already deleted is left alone."""
    if _settle(cfn, stack_id, 600) == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id, 600)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _gone_ok(undo, *absent_codes: str):
    """A cleanup that runs ``undo`` and returns quietly only on the resource's not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _clear_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            _gone_ok(lambda: logs.delete_log_group(logGroupName=name),
                     "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still reappearing after {budget_s}s")
            time.sleep(2)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _endpoint_host(ctx, iam, lam, logs) -> str:
    """Create a function behind an AWS_IAM function URL and return the URL's host name."""
    role_name = ctx.unique_name("sim2real-xsvc-hcty-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": role_name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role_arn.startswith("arn:aws") and f":role/{role_name}" in role_arn, (
        f"role ARN shape: {role_arn!r}"
    )

    fn = ctx.unique_name("sim2real-xsvc-hcty-")
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn}"))
    created = None
    for attempt in range(8):
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=3, MemorySize=128,
                Tags={"sim2real": fn},
            )
            break
        except ClientError as exc:
            # A just-created role can take a few seconds before Lambda may assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    assert created and created["FunctionArn"].startswith("arn:aws"), f"function: {created!r}"

    deadline = time.monotonic() + _budget(ctx, 120)
    while lam.get_function(FunctionName=fn)["Configuration"]["State"] != "Active":
        if time.monotonic() > deadline:
            raise AssertionError("function never reached Active")
        time.sleep(2)

    url = lam.create_function_url_config(FunctionName=fn, AuthType="AWS_IAM")["FunctionUrl"]
    host = urlparse(url).hostname or ""
    assert urlparse(url).scheme == "https" and ".lambda-url." in host, f"function URL: {url!r}"
    return host


def _body(host: str, match_string: str | None) -> str:
    config = {
        "Type": "HTTPS", "FullyQualifiedDomainName": host, "Port": 443,
        "ResourcePath": "/", "RequestInterval": 30, "FailureThreshold": 3,
    }
    if match_string is not None:
        config.update({"Type": "HTTPS_STR_MATCH", "SearchString": match_string})
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Probe": {
                "Type": "AWS::Route53::HealthCheck",
                "Properties": {"HealthCheckConfig": config},
            },
        },
        "Outputs": {"ProbeId": {"Value": {"Ref": "Probe"}}},
    })


def _probe_id(cfn, stack_id: str) -> str:
    outs = cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])
    found = [o["OutputValue"] for o in outs if o["OutputKey"] == "ProbeId"]
    assert len(found) == 1, f"stack outputs carry no single ProbeId: {outs!r}"
    return found[0]


def _is_uuid(value: str) -> bool:
    parts = value.split("-")
    return [len(p) for p in parts] == [8, 4, 4, 4, 12] and all(
        c in "0123456789abcdef" for c in value.replace("-", ""))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {got!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Changing HealthCheckConfig.Type on a deployed AWS::Route53::HealthCheck replaces it: an
    HTTPS_STR_MATCH health check with the search string takes a new id and the HTTPS one is gone.
    """
    cfn = ctx.client("cloudformation")
    r53 = ctx.client("route53")
    host = _endpoint_host(ctx, ctx.client("iam"), ctx.client("lambda"), ctx.client("logs"))
    needle = "up"

    stack_name = ctx.unique_name("sim2real-xsvc-hcty-")
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body(host, None),
        Tags=[{"Key": "sim2real", "Value": stack_name}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    assert stack_id.startswith("arn:aws") and ":stack/" in stack_id, f"StackId shape: {stack_id!r}"

    created = _settle(cfn, stack_id, _budget(ctx, 600))
    assert created == "CREATE_COMPLETE", f"stack create ended {created!r}"
    old_id = _probe_id(cfn, stack_id)
    assert _is_uuid(old_id), f"health check id shape: {old_id!r}"
    before = r53.get_health_check(HealthCheckId=old_id)["HealthCheck"]["HealthCheckConfig"]
    assert before["Type"] == "HTTPS", f"deployed Type {before['Type']!r}"
    assert "SearchString" not in before, f"an HTTPS health check carries {before['SearchString']!r}"

    cfn.update_stack(StackName=stack_id, TemplateBody=_body(host, needle))
    updated = _settle(cfn, stack_id, _budget(ctx, 600))
    assert updated == "UPDATE_COMPLETE", f"stack update ended {updated!r}"

    new_id = _probe_id(cfn, stack_id)
    assert _is_uuid(new_id), f"health check id shape: {new_id!r}"
    assert new_id != old_id, "a Type change kept the same health check id"
    after = r53.get_health_check(HealthCheckId=new_id)["HealthCheck"]["HealthCheckConfig"]
    assert (after["Type"], after.get("SearchString")) == ("HTTPS_STR_MATCH", needle), (
        f"replacement is {after.get('Type')!r} searching {after.get('SearchString')!r}"
    )
    assert (after["FullyQualifiedDomainName"], after["Port"], after["ResourcePath"]) == (
        host, 443, "/"), f"replacement targets {after!r}"

    code, message = _refusal(lambda: r53.get_health_check(HealthCheckId=old_id))
    assert code == "NoSuchHealthCheck", f"reading the replaced health check gave {code!r}"
    assert message.replace(old_id, "<id>") == "A health check with id <id> does not exist.", (
        f"message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
