"""w22n-inventory-contains-filter-type-rejected-while-begin-with-is-accepted."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "w22n-inventory-contains-filter-type-rejected-while-begin-with-is-accepted"
GROUP = "managed-node-filter-validation"
SERVICES = ["ssm"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetInventory's filter Type is a closed enum: Contains is refused with
    ValidationException naming the offending value and the enum's value set, while BeginWith
    on the same key is accepted and returns only matching records.
    """
    ssm = ctx.client("ssm")
    ok = ssm.get_inventory(Filters=[{"Key": "AWS:InstanceInformation.PlatformName",
                                     "Values": ["Microsoft Windows Server 2022"],
                                     "Type": "BeginWith"}])["Entities"]
    names = {row.get("PlatformName") for e in ok
             for row in e["Data"].get("AWS:InstanceInformation", {}).get("Content", [])}
    assert all(n.startswith("Microsoft Windows Server 2022") for n in names), names
    error = _client_error(lambda: ssm.get_inventory(Filters=[
        {"Key": "AWS:InstanceInformation.PlatformName", "Values": ["2022"], "Type": "Contains"}]))
    code, message = error["Code"], error["Message"]
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value 'Contains' at 'filters.1.member.type' failed to "
        "satisfy constraint: Member must satisfy enum value set: "
        "[NotEqual, BeginWith, Equal, LessThan, GreaterThan, Exists]",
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
