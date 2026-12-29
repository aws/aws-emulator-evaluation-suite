"""list-linux-subscription-instances-filter-name-set-enforced."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-linux-subscription-instances-filter-name-set-enforced"
GROUP = "error-semantics"
SERVICES = ["license-manager-linux-subscriptions"]

_ACCEPTED = (
    ("AccountID", None),
    ("AmiId", "ami-0123456789abcdef0"),
    ("DualSubscription", "true"),
    ("InstanceID", "i-0123456789abcdef0"),
    ("InstanceType", "t3.micro"),
    ("ProductCode", "bz0vcy31ooqlzk5tsash4r1ik"),
    ("Region", None),
    ("UsageOperation", "RunInstances:0010"),
)
_REFUSED = ("AmiID", "Status", "region", "InstanceStatus")
_PAGE_OUT_OF_RANGE = 101


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLinuxSubscriptionInstances matches filter names exactly and case-sensitively: AccountID,
    AmiId, DualSubscription, InstanceID, InstanceType, ProductCode, Region and UsageOperation pass
    filter validation, while AmiID, Status, region and InstanceStatus are refused by name."""
    lls = ctx.client("license-manager-linux-subscriptions")
    want_page = ("ValidationException", f"Invalid value for maximum results: {_PAGE_OUT_OF_RANGE}")

    own = {"AccountID": ctx.account, "Region": ctx.region}
    for name, sample in _ACCEPTED:
        value = own.get(name, sample)
        got = _refusal(
            lambda n=name, v=value: lls.list_linux_subscription_instances(
                MaxResults=_PAGE_OUT_OF_RANGE,
                Filters=[{"Name": n, "Operator": "Equal", "Values": [v]}],
            )
        )
        assert got == want_page, (
            f"filter name {name!r} should pass filter validation and leave only MaxResults to "
            f"refuse: expected {want_page!r}, got {got!r}"
        )

    for name in _REFUSED:
        got = _refusal(
            lambda n=name: lls.list_linux_subscription_instances(
                MaxResults=_PAGE_OUT_OF_RANGE,
                Filters=[{"Name": n, "Operator": "Equal", "Values": ["x"]}],
            )
        )
        want_name = ("ValidationException", f"Invalid Filter name {name}")
        assert got == want_name, f"filter name {name!r}: expected {want_name!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
