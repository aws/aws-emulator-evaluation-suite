"""last-failure-reason-rejected-for-calculated-parent-while-its-endpoint-child-is-served."""

from __future__ import annotations

import io
import ipaddress
import json
import re
import time
import urllib.parse
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "last-failure-reason-rejected-for-calculated-parent-while-its-endpoint-child-is-served"
GROUP = "health-check"
SERVICES = ["route53"]

#: Longest the checkers may take to register the child health check and probe it.
_CHILD_WAIT_S = 600
#: The child's per-checker failure for an endpoint answering 403 to unsigned requests; the
#: endpoint address the checker resolved follows it.
_FORBIDDEN = "Failure: HTTP Status Code 403, Forbidden. Resolved IP: "
#: The checker Regions of the model's HealthCheckRegion enum.
_CHECKER_REGIONS = {
    "us-east-1",
    "us-west-1",
    "us-west-2",
    "eu-west-1",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-northeast-1",
    "sa-east-1",
}
_HEALTH_CHECK_ID = re.compile(r"[A-Za-z0-9-]{1,64}")
#: With no Regions list every checker Region probes, and a Regions list holds at least three.
_MIN_REGIONS = 3
_CALCULATED_REFUSAL = (
    "Invalid parameter : To get the status of a calculated health check, use either the "
    "Route 53 console or the CloudWatch console. The GetHealthCheckStatus action can't return "
    "the health of calculated health checks."
)


def _delete_unless_gone(delete, gone_code):
    """A cleanup that tolerates only ``gone_code`` and raises on every other failure."""

    def cleanup():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise

    return cleanup


def _code_and_message(call):
    """The refusal ``call`` raises as (code, message); a success raises AssertionError."""
    try:
        got = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {got!r}")


def _signed_only_endpoint(ctx):
    """Hostname of a new function URL with AWS_IAM auth: unsigned probes are answered 403."""
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role_name = ctx.unique_name("sim2real-calc-hc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_delete_unless_gone(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("main.py", "def lambda_handler(event, context):\n    return 'ok'\n")
    function = ctx.unique_name("sim2real-calc-hc-fn-")
    tries = 0
    while True:
        try:
            lam.create_function(
                FunctionName=function,
                Runtime="python3.12",
                Role=role_arn,
                Handler="main.lambda_handler",
                Code={"ZipFile": archive.getvalue()},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            tries += 1
            # Lambda refuses a role IAM has not yet propagated as assumable.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or tries >= 10:
                raise
            time.sleep(min(2**tries, 16))
    ctx.on_cleanup(
        _delete_unless_gone(
            lambda: lam.delete_function(FunctionName=function), "ResourceNotFoundException"
        )
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    url = lam.create_function_url_config(FunctionName=function, AuthType="AWS_IAM")["FunctionUrl"]
    hostname = urllib.parse.urlparse(url).hostname
    assert hostname, f"the function URL {url!r} carries no hostname"
    return hostname


def _new_health_check(ctx, r53, config):
    hc_id = r53.create_health_check(
        CallerReference=ctx.unique_name("sim2real-calc-hc-"), HealthCheckConfig=config
    )["HealthCheck"]["Id"]
    ctx.on_cleanup(
        _delete_unless_gone(lambda: r53.delete_health_check(HealthCheckId=hc_id), "NoSuchHealthCheck")
    )
    # The HealthCheckId shape caps an id at 64 characters, and an id is a URI path segment.
    assert _HEALTH_CHECK_ID.fullmatch(hc_id), (
        f"the {config['Type']} health check was given an id of {len(hc_id)} characters, "
        "not 1-64 letters, digits and hyphens"
    )
    r53.change_tags_for_resource(
        ResourceType="healthcheck", ResourceId=hc_id, AddTags=[{"Key": "sim2real", "Value": CHECK}]
    )
    return hc_id


def _is_forbidden(status):
    """Whether ``status`` is the 403 failure followed by a parseable endpoint IP."""
    if not status.startswith(_FORBIDDEN):
        return False
    try:
        ipaddress.ip_address(status[len(_FORBIDDEN) :])
    except ValueError:
        return False
    return True


def _child_failures(r53, hc_id, until):
    """The child's observations once every one is the 403 and three Regions have reported.

    Earlier failures from probes before the URL was routable, and NoSuchHealthCheck while the
    checkers register the health check, are waited out.
    """
    while True:
        try:
            obs = r53.get_health_check_last_failure_reason(HealthCheckId=hc_id)[
                "HealthCheckObservations"
            ]
            seen = sorted((o["Region"], o["StatusReport"]["Status"]) for o in obs)
            regions = {o["Region"] for o in obs}
            if all(_is_forbidden(st) for _, st in seen) and len(regions) >= _MIN_REGIONS:
                return obs
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchHealthCheck":
                raise
            seen = "NoSuchHealthCheck"
        if time.monotonic() > until:
            raise AssertionError(f"the child's last failure reason was still {seen!r}")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """GetHealthCheckLastFailureReason refuses a calculated health check with InvalidInput, while
    the endpoint health check it aggregates answers with a 403 failure and resolved IP from
    checkers in at least three checker Regions.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_GetHealthCheckLastFailureReason.html
    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/health-checks-creating-values.html
    """
    r53 = ctx.client("route53")
    child = _new_health_check(
        ctx,
        r53,
        {
            "Type": "HTTPS",
            "FullyQualifiedDomainName": _signed_only_endpoint(ctx),
            "Port": 443,
            "ResourcePath": "/",
            "EnableSNI": True,
            "RequestInterval": 30,
            "FailureThreshold": 1,
        },
    )
    parent = _new_health_check(
        ctx,
        r53,
        {"Type": "CALCULATED", "HealthThreshold": 1, "ChildHealthChecks": [child]},
    )

    stored = r53.get_health_check(HealthCheckId=parent)["HealthCheck"]["HealthCheckConfig"]
    assert stored["Type"] == "CALCULATED", f"the parent's type reads back as {stored['Type']!r}"
    assert stored["ChildHealthChecks"] == [child], (
        f"the parent aggregates {stored['ChildHealthChecks']!r}, not only its child"
    )

    got = _code_and_message(lambda: r53.get_health_check_last_failure_reason(HealthCheckId=parent))
    assert got == ("InvalidInput", _CALCULATED_REFUSAL), (
        f"the calculated parent's last failure reason answered {got!r}"
    )

    left = ctx.time_left()
    budget = _CHILD_WAIT_S if left is None else min(_CHILD_WAIT_S, left - 90)
    observations = _child_failures(r53, child, time.monotonic() + max(budget, 60))
    regions = sorted({o["Region"] for o in observations})
    assert set(regions) <= _CHECKER_REGIONS, (
        f"the child's observations name Regions {regions!r}, not only health checker Regions"
    )

    again = _code_and_message(
        lambda: r53.get_health_check_last_failure_reason(HealthCheckId=parent)
    )
    assert again == ("InvalidInput", _CALCULATED_REFUSAL), (
        f"once the child reported failures the parent answered {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
