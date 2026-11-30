"""asgdx-tcp-group-health-check-defaults-when-omitted."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "asgdx-tcp-group-health-check-defaults-when-omitted"
GROUP = "representation"
SERVICES = ['elbv2']

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A TCP target group created without health-check parameters gets the defaults (TCP on
    traffic-port, 30 s interval, 10 s timeout, 5 healthy / 2 unhealthy) and no HealthCheckPath/Matcher."""
    elbv2 = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-asgdx-def-")
    vpc = _vpc(ctx, tok)
    arn = elbv2.create_target_group(Name=f"s2r-def-{tok[-12:]}", Protocol="TCP", Port=44300, VpcId=vpc,
                                    TargetType="instance")["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _teardown(lambda: elbv2.delete_target_group(TargetGroupArn=arn),
                                     f"target group {arn}", gone_codes=("TargetGroupNotFound",)))
    tg = elbv2.describe_target_groups(TargetGroupArns=[arn])["TargetGroups"][0]
    got = {k: tg.get(k) for k in ("HealthCheckProtocol", "HealthCheckPort", "HealthCheckEnabled",
                                  "HealthCheckIntervalSeconds", "HealthCheckTimeoutSeconds",
                                  "HealthyThresholdCount", "UnhealthyThresholdCount")}
    want = {"HealthCheckProtocol": "TCP", "HealthCheckPort": "traffic-port", "HealthCheckEnabled": True,
            "HealthCheckIntervalSeconds": 30, "HealthCheckTimeoutSeconds": 10,
            "HealthyThresholdCount": 5, "UnhealthyThresholdCount": 2}
    assert got == want, f"omitted health check defaulted to {got!r}, expected {want!r}"
    extra = sorted(k for k in ("HealthCheckPath", "Matcher") if k in tg)
    assert extra == [], f"a TCP health check must carry no {extra!r}; got {[tg[k] for k in extra]!r}"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _teardown(fn, what: str, *, retry_codes=(), gone_codes=(), timeout_s=600.0) -> None:
    """Run one delete as cleanup: retry the named transient refusals (a dependency still draining)
    within a bounded deadline, treat a not-found as done, and raise otherwise."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code in retry_codes and time.monotonic() < deadline:
                time.sleep(10)
                continue
            teardown_code = exc.response.get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
            return
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


def _tag_spec(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type, "Tags": [{"Key": "Name", "Value": name}]}]


def _vpc(ctx, tok: str) -> str:
    """A bare VPC to scope the resource to; nothing here needs a subnet."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="172.25.0.0/16", TagSpecifications=_tag_spec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}",
                                     retry_codes=("DependencyViolation",),
                                     gone_codes=("InvalidVpcID.NotFound",)))
    _poll(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"], lambda s: s == "available",
          timeout_s=60.0, interval_s=2.0, description=f"vpc {vpc} available")
    return vpc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
