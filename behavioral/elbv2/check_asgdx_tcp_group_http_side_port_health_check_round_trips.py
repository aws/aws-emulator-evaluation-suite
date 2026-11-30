"""asgdx-tcp-group-http-side-port-health-check-round-trips."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "asgdx-tcp-group-http-side-port-health-check-round-trips"
GROUP = "representation"
SERVICES = ['elbv2']

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A TCP target group with an HTTP health check on another port and path reads back every declared
    value, the port as the string "4000", and the default HTTP matcher 200-399."""
    elbv2 = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-asgdx-hc-")
    vpc = _vpc(ctx, tok)
    arn = _target_group(ctx, vpc, f"s2r-hc-{tok[-12:]}")
    tg = elbv2.describe_target_groups(TargetGroupArns=[arn])["TargetGroups"][0]
    got = {k: tg.get(k) for k in (*HC, "Protocol", "Port", "HealthCheckEnabled", "TargetType")}
    want = {**HC, "Protocol": "TCP", "Port": TRAFFIC_PORT, "HealthCheckEnabled": True, "TargetType": "instance"}
    assert got == want, f"DescribeTargetGroups returned {got!r}, declared {want!r}"
    assert isinstance(tg["HealthCheckPort"], str), f"HealthCheckPort came back as {type(tg['HealthCheckPort']).__name__}"
    assert tg.get("Matcher") == {"HttpCode": "200-399"}, f"HTTP health-check matcher default is {tg.get('Matcher')!r}"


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


#: An HTTP probe of a side port on a TCP traffic port.
HC = {"HealthCheckProtocol": "HTTP", "HealthCheckPort": "4000", "HealthCheckPath": "/sync-health-check",
      "HealthCheckIntervalSeconds": 20, "HealthCheckTimeoutSeconds": 10,
      "HealthyThresholdCount": 2, "UnhealthyThresholdCount": 10}
TRAFFIC_PORT = 44300


def _target_group(ctx, vpc: str, name: str, **overrides) -> str:
    elbv2 = ctx.client("elbv2")
    hc = {**HC, **overrides}
    tg = elbv2.create_target_group(Name=name, Protocol="TCP", Port=TRAFFIC_PORT, VpcId=vpc,
                                   TargetType="instance", HealthCheckEnabled=True, **hc)
    arn = tg["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _teardown(lambda: elbv2.delete_target_group(TargetGroupArn=arn),
                                     f"target group {arn}", retry_codes=("ResourceInUse",),
                                     gone_codes=("TargetGroupNotFound",)))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
