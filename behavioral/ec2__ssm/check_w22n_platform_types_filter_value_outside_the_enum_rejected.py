"""w22n-platform-types-filter-value-outside-the-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "w22n-platform-types-filter-value-outside-the-enum-rejected"
GROUP = "managed-node-filter-validation"
SERVICES = ["ssm"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """`PlatformTypes` is a closed enum (Windows, Linux, MacOS), case-sensitive: `windows` and
    `Windows2022` are both refused with InvalidInstanceInformationFilterValue and its exact
    valid-values message, in both the `Filters` and legacy `InstanceInformationFilterList` dialects."""
    ssm = ctx.client("ssm")
    # positive control: the canonical value is accepted, and narrows to Windows records only
    ok = ssm.describe_instance_information(
        Filters=[{"Key": "PlatformTypes", "Values": ["Windows"]}])["InstanceInformationList"]
    assert isinstance(ok, list), ok
    assert {i.get("PlatformType") for i in ok} <= {"Windows"}, (
        f"PlatformTypes=Windows returned non-Windows records: {[i.get('PlatformType') for i in ok]!r}"
    )
    legacy_ok = ssm.describe_instance_information(InstanceInformationFilterList=[
        {"key": "PlatformTypes", "valueSet": ["Windows"]}])["InstanceInformationList"]
    assert isinstance(legacy_ok, list), legacy_ok

    want = (
        "InvalidInstanceInformationFilterValue",
        "PlatformTypes filter is invalid, valid values are Windows, Linux, MacOS",
    )
    for value in ("windows", "Windows2022"):
        got = _error(lambda v=value: ssm.describe_instance_information(
            Filters=[{"Key": "PlatformTypes", "Values": [v]}]))
        assert got == want, (
            f"Filters PlatformTypes={value!r} must be refused with {want!r}, got {got!r}"
        )
        got = _error(lambda v=value: ssm.describe_instance_information(
            InstanceInformationFilterList=[{"key": "PlatformTypes", "valueSet": [v]}]))
        assert got == want, (
            f"legacy PlatformTypes={value!r} must be refused with {want!r}, got {got!r}"
        )


def _error(fn):
    """Call fn(); return its botocore (code, message). An unexpected SUCCESS raises, because an
    emulator ACCEPTING input real AWS refuses is the strongest signal available."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
