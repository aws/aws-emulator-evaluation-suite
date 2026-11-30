"""asgdx-modify-tcp-probe-to-http-without-matcher-rejected."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "asgdx-modify-tcp-probe-to-http-without-matcher-rejected"
GROUP = "validation"
SERVICES = ['elbv2']

@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyTargetGroup to an HTTP probe without a Matcher is rejected and keeps the TCP probe,
    though create fills that Matcher by default; with the Matcher it applies, keeping ARN and port."""
    elbv2 = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-asgdx-mod-")
    vpc = _vpc(ctx, tok)
    arn = elbv2.create_target_group(Name=f"s2r-mod-{tok[-12:]}", Protocol="TCP", Port=TRAFFIC_PORT, VpcId=vpc,
                                    TargetType="instance")["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _teardown(lambda: elbv2.delete_target_group(TargetGroupArn=arn),
                                     f"target group {arn}", gone_codes=("TargetGroupNotFound",)))
    code, code_msg = _error(lambda: elbv2.modify_target_group(TargetGroupArn=arn, **HC))
    assert code == "ValidationError", f"an HTTP probe modified in with no Matcher was answered {code!r}"
    want = "Path and return code are required for layer 7 health checks."
    assert code_msg == want, f"the matcher-less modify said {code_msg!r}, expected {want!r}"
    tg = elbv2.describe_target_groups(TargetGroupArns=[arn])["TargetGroups"][0]
    kept = (tg["HealthCheckProtocol"], tg["HealthCheckPort"], tg.get("HealthCheckPath"))
    assert kept == ("TCP", "traffic-port", None), f"the rejected modify changed the probe to {kept!r}"

    out = elbv2.modify_target_group(TargetGroupArn=arn, Matcher={"HttpCode": "200-399"}, **HC)["TargetGroups"][0]
    assert out["TargetGroupArn"] == arn, f"ModifyTargetGroup answered for {out['TargetGroupArn']!r}"
    tg = elbv2.describe_target_groups(TargetGroupArns=[arn])["TargetGroups"][0]
    got = {k: tg.get(k) for k in (*HC, "Protocol", "Port", "Matcher")}
    want = {**HC, "Protocol": "TCP", "Port": TRAFFIC_PORT, "Matcher": {"HttpCode": "200-399"}}
    assert got == want, f"after ModifyTargetGroup the group reads {got!r}, expected {want!r}"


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
    """The AWS (code, message) fn() raises; a success raises AssertionError."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response.get("Error", {}).get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _teardown(fn, what: str, *, retry_codes=(), gone_codes=(), timeout_s=600.0) -> None:
    """Run one teardown delete: retry the named transient refusals within a bounded deadline,
    treat not-found as done, and raise otherwise."""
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
