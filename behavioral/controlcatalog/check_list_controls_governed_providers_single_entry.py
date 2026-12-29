"""list-controls-governed-providers-single-entry."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-controls-governed-providers-single-entry"
GROUP = "limits"
SERVICES = ["controlcatalog"]

_PREFIX = "1 validation error detected: Value at 'filter.governedProviders' failed to satisfy constraint: "
_TOO_FEW = ("ValidationException", _PREFIX + "Member must have length greater than or equal to 1")
_TOO_MANY = ("ValidationException", _PREFIX + "Member must have length less than or equal to 1")


def _refused(call):
    """(code, message) of the refusal ``call`` meets; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"ListControls accepted a GovernedProviders list it should refuse: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GovernedProviders takes exactly one entry: one provider is accepted and scopes the
    listing to controls governing it, while an empty list and a two-entry list are refused with
    ValidationException, each with its own bound in the message."""
    cc = ctx.client("controlcatalog", config=Config(parameter_validation=False))

    one = cc.list_controls(MaxResults=10, Filter={"GovernedProviders": ["AWS"]})["Controls"]
    assert one, "a single AWS provider entry should match at least one control"
    outside = [c["Arn"] for c in one if "AWS" not in c.get("GovernedProviders", [])]
    assert not outside, f"{len(outside)} control(s) matched for AWS do not list AWS among their providers"

    got = _refused(lambda: cc.list_controls(MaxResults=10, Filter={"GovernedProviders": []}))
    assert got == _TOO_FEW, f"an empty provider list: expected {_TOO_FEW!r}, got {got!r}"

    got = _refused(lambda: cc.list_controls(MaxResults=10, Filter={"GovernedProviders": ["AWS", "ZQ"]}))
    assert got == _TOO_MANY, f"a two-entry provider list: expected {_TOO_MANY!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
