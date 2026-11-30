"""asghc-target-group-health-check-interval-lowered-below-the-stored-timeout-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asghc-target-group-health-check-interval-lowered-below-the-stored-timeout-rejected"
GROUP = "health-check-bounds"
SERVICES = ["ec2", "elbv2"]

#: Teardown waits on dependents releasing: a target group still referenced by a listener.
_TEARDOWN_DEADLINE_S = 600

#: The stack's health check, verbatim: HTTP on :4000 at /health-check, 20 s / 10 s, 2 healthy,
#: 10 unhealthy.
_HC = {
    "HealthCheckEnabled": True,
    "HealthCheckProtocol": "HTTP",
    "HealthCheckPort": "4000",
    "HealthCheckPath": "/health-check",
    "HealthCheckIntervalSeconds": 20,
    "HealthCheckTimeoutSeconds": 10,
    "HealthyThresholdCount": 2,
    "UnhealthyThresholdCount": 10,
}


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Lowering only the health-check interval below the group's STORED 10 s timeout is refused
    ValidationError and leaves the check as it was; lowering it to equal the timeout is accepted,
    so the cross-field rule is evaluated against stored state, not just the request."""
    elb = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-asghc-")
    arn = _target_group(ctx, tok, ctx.network().vpc_id)
    assert _check(ctx, arn) == (20, 10), f"the created check reads {_check(ctx, arn)!r}"

    want = ("ValidationError", "Health check interval must be greater than the timeout.")
    got = _error(lambda: elb.modify_target_group(TargetGroupArn=arn, HealthCheckIntervalSeconds=5))
    assert got == want, f"interval 5 under the stored 10 s timeout was answered {got!r}, expected {want!r}"
    assert _check(ctx, arn) == (20, 10), f"the refused modify changed the check: {_check(ctx, arn)!r}"

    elb.modify_target_group(TargetGroupArn=arn, HealthCheckIntervalSeconds=10)
    assert _check(ctx, arn) == (10, 10), (
        f"an interval equal to the stored timeout should be accepted: {_check(ctx, arn)!r}")


def _check(ctx, arn: str) -> tuple[int, int]:
    """(interval, timeout) of the group's health check, read back through DescribeTargetGroups."""
    tg = ctx.client("elbv2").describe_target_groups(TargetGroupArns=[arn])["TargetGroups"][0]
    return tg["HealthCheckIntervalSeconds"], tg["HealthCheckTimeoutSeconds"]


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _tagspec(kind: str, name: str) -> list[dict]:
    """Tag at create, in the same call, so a leaked EC2 resource stays identifiable by its tag."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "asghc"}]}]


def _retry_teardown(fn, what: str, *, codes=("DependencyViolation",), timeout_s=None) -> None:
    """Delete, retrying only while a dependent is still releasing.

    A failure raises; a NotFound is success because the resource is already gone.
    """
    deadline = time.monotonic() + (timeout_s or _TEARDOWN_DEADLINE_S)
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if code not in codes or time.monotonic() >= deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
        time.sleep(5)


def _target_group(ctx, name: str, vpc: str, **overrides) -> str:
    """The stack's NLB target group: TCP 44300, instance targets, HTTP health check on :4000."""
    elb = ctx.client("elbv2")
    kw = dict(_HC)
    kw.update(overrides)
    arn = elb.create_target_group(Name=name, Protocol="TCP", Port=44300, VpcId=vpc,
                                  TargetType="instance",
                                  Tags=[{"Key": "sim2real", "Value": "asghc"}],
                                  **kw)["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _retry_teardown(lambda: elb.delete_target_group(TargetGroupArn=arn),
                                           f"target group {arn}", codes=("ResourceInUse",)))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
