"""asgdx-unhealthy-threshold-above-ten-rejected."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "asgdx-unhealthy-threshold-above-ten-rejected"
GROUP = "validation"
SERVICES = ['elbv2']

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTargetGroup with UnhealthyThresholdCount=11 fails with ValidationError and creates nothing,
    while 10, the ceiling, is accepted."""
    elbv2 = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-asgdx-thr-")
    vpc = _vpc(ctx, tok)
    bad = f"s2r-thr11-{tok[-12:]}"
    ctx.on_cleanup(lambda: _teardown(lambda: _delete_by_name(ctx, bad), f"target group {bad}",
                                     gone_codes=("TargetGroupNotFound",)))
    # botocore does not enforce the ceiling client-side, so the service itself refuses 11.
    code, code_msg = _error(lambda: elbv2.create_target_group(
        Name=bad, Protocol="TCP", Port=44300, VpcId=vpc, UnhealthyThresholdCount=11))
    assert code == "ValidationError", f"UnhealthyThresholdCount=11 was answered {code!r}, not ValidationError"
    want = ("1 validation error detected: Value '11' at 'unhealthyThresholdCount' failed to satisfy "
            "constraint: Member must have value less than or equal to 10")
    assert code_msg == want, f"UnhealthyThresholdCount=11 was refused with {code_msg!r}, expected {want!r}"
    left, left_msg = _error(lambda: elbv2.describe_target_groups(Names=[bad]))
    assert left == "TargetGroupNotFound", f"the rejected create left a target group behind (lookup: {left!r})"
    want_left = "One or more target groups not found"
    assert left_msg == want_left, f"the lookup of {bad!r} said {left_msg!r}, expected {want_left!r}"

    arn = _target_group(ctx, vpc, f"s2r-thr10-{tok[-12:]}")
    got = elbv2.describe_target_groups(TargetGroupArns=[arn])["TargetGroups"][0]["UnhealthyThresholdCount"]
    assert got == 10, f"the control group's UnhealthyThresholdCount is {got!r}, declared 10"


def _delete_by_name(ctx, name: str) -> None:
    elbv2 = ctx.client("elbv2")
    for tg in elbv2.describe_target_groups(Names=[name])["TargetGroups"]:
        elbv2.delete_target_group(TargetGroupArn=tg["TargetGroupArn"])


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


def _error(fn) -> tuple[str, str]:
    """The AWS error code fn() raises. Raises if the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response.get("Error", {}).get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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
