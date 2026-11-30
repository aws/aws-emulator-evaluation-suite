"""target-group-anomaly-mitigation-requires-weighted-random-algorithm-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "target-group-anomaly-mitigation-requires-weighted-random-algorithm-rejected"
GROUP = "target-group-attribute-validation"
SERVICES = ["elbv2"]


def expect_error(fn, code, message):
    """Assert ``fn()`` raises exactly ``(code, message)``."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {(code, message)!r}, but the call succeeded: {result!r}")


_ANOMALY_WITH_LOR = (
    "InvalidConfigurationRequest",
    "You cannot enable both anomaly mitigation and least outstanding requests algorithm on a target group",
)


def _attrs(elb, tg_arn):
    return {a["Key"]: a["Value"] for a in elb.describe_target_group_attributes(
        TargetGroupArn=tg_arn)["Attributes"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyTargetGroupAttributes refuses load_balancing.algorithm.anomaly_mitigation=on paired
    with load_balancing.algorithm.type=least_outstanding_requests, leaving both attributes
    unchanged, and accepts the identical anomaly_mitigation value paired with weighted_random.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_ModifyTargetGroupAttributes.html
    """
    elb = ctx.client("elbv2")
    net = ctx.network()

    tg_arn = elb.create_target_group(
        Name=ctx.unique_name("sim2real-behav-tg-")[:32].rstrip("-"),
        Protocol="HTTP", Port=80, VpcId=net.vpc_id, TargetType="ip",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: elb.delete_target_group(TargetGroupArn=tg_arn))

    before = _attrs(elb, tg_arn)
    assert before.get("load_balancing.algorithm.type") == "round_robin", before
    assert before.get("load_balancing.algorithm.anomaly_mitigation") == "off", before

    expect_error(
        lambda: elb.modify_target_group_attributes(
            TargetGroupArn=tg_arn,
            Attributes=[
                {"Key": "load_balancing.algorithm.type", "Value": "least_outstanding_requests"},
                {"Key": "load_balancing.algorithm.anomaly_mitigation", "Value": "on"},
            ],
        ),
        *_ANOMALY_WITH_LOR,
    )

    # The rejected batch changed neither attribute: an independent read, through Describe rather
    # than the Modify that was refused, shows the pre-call values untouched.
    after_reject = _attrs(elb, tg_arn)
    assert after_reject.get("load_balancing.algorithm.type") == "round_robin", after_reject
    assert after_reject.get("load_balancing.algorithm.anomaly_mitigation") == "off", after_reject

    # Positive control: the identical anomaly_mitigation value, paired with weighted_random
    # instead of least_outstanding_requests, is accepted.
    elb.modify_target_group_attributes(
        TargetGroupArn=tg_arn,
        Attributes=[
            {"Key": "load_balancing.algorithm.type", "Value": "weighted_random"},
            {"Key": "load_balancing.algorithm.anomaly_mitigation", "Value": "on"},
        ],
    )
    after_accept = _attrs(elb, tg_arn)
    assert after_accept.get("load_balancing.algorithm.type") == "weighted_random", after_accept
    assert after_accept.get("load_balancing.algorithm.anomaly_mitigation") == "on", after_accept


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
