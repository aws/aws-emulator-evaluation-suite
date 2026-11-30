"""target-group-deregistration-delay-above-3600-seconds-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "target-group-deregistration-delay-above-3600-seconds-rejected"
GROUP = "target-group-config"
SERVICES = ["cloudwatch", "elbv2", "s3"]

_KEY = "deregistration_delay.timeout_seconds"
_TAGS = [{"Key": "sim2real", "Value": "api-and-observability"},
         {"Key": "sim2real:managed", "Value": "true"}]


@tags("axis:rejection", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An IP target group's deregistration delay accepts both ends of 0-3600 seconds, and 3601 or -1
    is refused with the exact range message, leaving the stored delay as it was.
    """
    elb = ctx.client("elbv2")
    tok = ctx.unique_name("sim2real-tg-")
    tg = elb.create_target_group(
        Name=tok, Protocol="HTTP", Port=8080, VpcId=ctx.network().vpc_id, TargetType="ip",
        HealthCheckPath="/health", Tags=list(_TAGS))["TargetGroups"][0]
    arn = tg["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=arn),
                             "TargetGroupNotFound"))

    def delay():
        attrs = elb.describe_target_group_attributes(TargetGroupArn=arn)["Attributes"]
        return {a["Key"]: a["Value"] for a in attrs}[_KEY]

    def set_delay(value: str):
        return elb.modify_target_group_attributes(
            TargetGroupArn=arn, Attributes=[{"Key": _KEY, "Value": value}])

    assert delay() == "300", f"the deregistration delay should default to 300, reads {delay()!r}"
    set_delay("3600")
    assert delay() == "3600", f"the upper bound 3600 reads back {delay()!r}"

    over = _error(lambda: set_delay("3601"))
    assert over == ("ValidationError", f"'{_KEY}' value '3601' must be between '0-3600' inclusive"), (
        f"a 3601 s deregistration delay answered {over!r}")
    assert delay() == "3600", f"the refused 3601 changed the stored delay to {delay()!r}"

    set_delay("0")
    assert delay() == "0", f"the lower bound 0 reads back {delay()!r}"
    under = _error(lambda: set_delay("-1"))
    assert under == ("ValidationError", f"'{_KEY}' value '-1' must be between '0-3600' inclusive"), (
        f"a -1 s deregistration delay answered {under!r}")
    assert delay() == "0", f"the refused -1 changed the stored delay to {delay()!r}"


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; a success fails the check."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; it must be refused")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; ``not_found`` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
