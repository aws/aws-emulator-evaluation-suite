"""last-failure-reason-reports-each-checker-refused-by-an-iam-function-url."""

from __future__ import annotations

import io
import ipaddress
import json
import re
import time
import urllib.parse
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "last-failure-reason-reports-each-checker-refused-by-an-iam-function-url"
GROUP = "health-check"
SERVICES = ["route53"]

#: Longest the checkers may take to register the new health check and report a probe.
_REPORT_WAIT_S = 600
#: How a checker's last failure starts for an endpoint that answers 403 to its unsigned request;
#: the endpoint address the checker resolved follows it.
_REFUSED = "Failure: HTTP Status Code 403, Forbidden. Resolved IP: "
#: Route 53 health checker locations (the model's HealthCheckRegion enum): global checker sites,
#: not the Region the check runs in.
_CHECKER_REGIONS = frozenset(
    {
        "us-east-1",
        "us-west-1",
        "us-west-2",
        "eu-west-1",
        "ap-southeast-1",
        "ap-southeast-2",
        "ap-northeast-1",
        "sa-east-1",
    }
)
#: A health check with no Regions list is probed from every checker Region, and a Regions list
#: holds at least three (HealthCheckRegionList), so at least three Regions report.
_MIN_REGIONS = 3
#: CheckedTime is stamped by the checkers' clocks and bounded by this host's: both keep network
#: time, so the bound allows them to disagree by a few seconds, never by a probe interval.
_SKEW = timedelta(seconds=5)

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


def _swallow(undo, *gone_codes):
    """Run a delete; only the resource's own not-found codes count as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn):
    """(code, message) of the refusal ``fn`` meets; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _handler_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", "def handler(event, context):\n    return {'statusCode': 200}\n")
    return buf.getvalue()


def _iam_function_url_host(ctx):
    """A function whose URL requires SigV4, so every unsigned health-checker request gets 403."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role = ctx.unique_name("sim2real-hcfr-role-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-hcfr-fn-")
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn,
                Runtime="python3.12",
                Role=arn,
                Handler="app.handler",
                Code={"ZipFile": _handler_zip()},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 15))
    ctx.on_cleanup(
        _swallow(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    url = lam.create_function_url_config(FunctionName=fn, AuthType="AWS_IAM")["FunctionUrl"]
    host = urllib.parse.urlparse(url).hostname
    assert host, f"CreateFunctionUrlConfig returned a URL with no host: {url!r}"
    return host


def _resolved_ip(status):
    """The endpoint IP a 403 failure names, or None for any other status."""
    if not status.startswith(_REFUSED):
        return None
    try:
        return ipaddress.ip_address(status[len(_REFUSED) :])
    except ValueError:
        return None


def _poll_refused(r53, hc_id, deadline):
    """Observations once every checker's last failure is the endpoint's 403.

    A checker that probed before the function URL was routable keeps an earlier failure until
    its next probe; NoSuchHealthCheck answers while the checkers register the health check.
    """
    while True:
        try:
            obs = r53.get_health_check_last_failure_reason(HealthCheckId=hc_id)[
                "HealthCheckObservations"
            ]
            last = sorted((o["Region"], o["StatusReport"]["Status"]) for o in obs)
            refused = all(_resolved_ip(st) is not None for _, st in last)
            if refused and len({o["Region"] for o in obs}) >= _MIN_REGIONS:
                return obs
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchHealthCheck":
                raise
            last = "NoSuchHealthCheck"
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GetHealthCheckLastFailureReason answered {last!r} at the deadline, "
                f"not every observation {_REFUSED!r} and an IP address from at least "
                f"{_MIN_REGIONS} Regions"
            )
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """An HTTPS health check of a function URL that refuses unsigned requests reports a 403 failure
    from distinct checkers in at least three checker Regions, each with its own IP and a check
    time after the health check was created, and its id answers not-found after delete.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_GetHealthCheckLastFailureReason.html
    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/dns-failover-determining-health-of-endpoints.html
    """
    r53 = ctx.client("route53")
    host = _iam_function_url_host(ctx)

    before = datetime.now(timezone.utc)
    created = r53.create_health_check(
        CallerReference=ctx.unique_name("sim2real-hcfr-"),
        HealthCheckConfig={
            "Type": "HTTPS",
            "FullyQualifiedDomainName": host,
            "Port": 443,
            "ResourcePath": "/",
            "EnableSNI": True,
            "RequestInterval": 30,
            "FailureThreshold": 1,
        },
    )["HealthCheck"]
    hc_id = created["Id"]
    assert re.fullmatch(r"[A-Za-z0-9-]{1,64}", hc_id), (
        f"CreateHealthCheck returned an id of {len(hc_id)} characters, not 1-64 letters, digits "
        "and hyphens"
    )
    assert created["HealthCheckConfig"]["FullyQualifiedDomainName"] == host, (
        f"CreateHealthCheck echoed {created['HealthCheckConfig'].get('FullyQualifiedDomainName')!r}"
        f", not {host!r}"
    )
    ctx.on_cleanup(
        _swallow(lambda: r53.delete_health_check(HealthCheckId=hc_id), "NoSuchHealthCheck")
    )
    r53.change_tags_for_resource(
        ResourceType="healthcheck",
        ResourceId=hc_id,
        AddTags=[{"Key": "sim2real", "Value": CHECK}],
    )

    left = ctx.time_left()
    wait_s = min(_REPORT_WAIT_S, (left - 90) if left is not None else _REPORT_WAIT_S)
    observations = _poll_refused(r53, hc_id, time.monotonic() + max(wait_s, 60))

    regions = [o["Region"] for o in observations]
    assert set(regions) <= _CHECKER_REGIONS, (
        f"observations name Regions {sorted(regions)!r}, not all health checker Regions"
    )
    checker_ips = {o["IPAddress"] for o in observations}
    assert len(checker_ips) == len(observations), (
        f"{len(observations)} observations name only {len(checker_ips)} distinct checker IPs"
    )
    latest = datetime.now(timezone.utc) + _SKEW
    for o in observations:
        try:
            checker_ip = ipaddress.ip_address(o["IPAddress"])
        except ValueError:
            raise AssertionError(f"IPAddress {o['IPAddress']!r} is not an IP address") from None
        endpoint_ip = _resolved_ip(o["StatusReport"]["Status"])
        assert checker_ip != endpoint_ip, (
            f"the checker IPAddress {checker_ip} is the endpoint IP its status resolved"
        )
        checked = o["StatusReport"]["CheckedTime"]
        assert isinstance(checked, datetime), f"CheckedTime is {checked!r}, not a timestamp"
        assert before - _SKEW <= checked <= latest, (
            f"CheckedTime {checked.isoformat()} lies outside the health check's lifetime "
            f"{before.isoformat()} .. now, allowing {_SKEW}"
        )

    r53.delete_health_check(HealthCheckId=hc_id)
    code, message = _refusal(lambda: r53.get_health_check_last_failure_reason(HealthCheckId=hc_id))
    # The message names the run's own id; compare it with that id normalised away.
    shown = message.replace(hc_id, "<id>")
    assert (code, shown) == (
        "NoSuchHealthCheck",
        "A health check with id <id> does not exist.",
    ), f"the deleted health check's last failure reason answered {code!r}: {shown!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
