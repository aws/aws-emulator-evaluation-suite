"""w22n-inventory-count-aggregator-on-instance-status-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "w22n-inventory-count-aggregator-on-instance-status-rejected"
GROUP = "managed-node-filter-validation"
SERVICES = ["ssm"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetInventory's count aggregator accepts `AWS:InstanceInformation.PlatformName` but refuses
    its sibling `AWS:InstanceInformation.InstanceStatus` with InvalidAggregatorException, so an
    agent cannot count "Active" nodes by aggregation and must filter instead.
    """
    ssm = ctx.client("ssm")
    ok = ssm.get_inventory(Aggregators=[{"Expression": "AWS:InstanceInformation.PlatformName"}])
    assert isinstance(ok["Entities"], list), ok
    error = _client_error(lambda: ssm.get_inventory(
        Aggregators=[{"Expression": "AWS:InstanceInformation.InstanceStatus"}]))
    code, message = error["Code"], error["Message"]
    assert (code, message) == (
        "InvalidAggregatorException",
        "Attribute InstanceStatus of type AWS:InstanceInformation does not support count "
        "aggregator.",
    ), (code, message)


def _client_error(fn):
    """Call fn(); return its botocore Error dict. An unexpected SUCCESS raises, because an emulator
    ACCEPTING input real AWS refuses is the strongest signal available."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
