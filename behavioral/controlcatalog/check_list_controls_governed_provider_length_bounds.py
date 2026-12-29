"""list-controls-governed-provider-length-bounds."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-controls-governed-provider-length-bounds"
GROUP = "limits"
SERVICES = ["controlcatalog"]

_PROVIDER_REFUSAL = (
    "ValidationException",
    "1 validation error detected: Value at 'filter.governedProviders' failed to satisfy "
    "constraint: Member must satisfy constraint: [Member must have length less than or equal "
    "to 64, Member must have length greater than or equal to 2, Member must satisfy regular "
    "expression pattern: [A-Z]{2,64}]",
)


def _refused_with(call):
    """Code and message of the ClientError ``call`` raises; success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"ListControls accepted a provider it should refuse and answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A GovernedProviders filter value is 2 to 64 uppercase letters: an unknown provider of 2
    and of 64 letters is accepted and governs no control, while 1 and 65 letters are refused
    with ValidationException."""
    cc = ctx.client("controlcatalog", config=Config(parameter_validation=False))

    for provider in ("QJ", "QJ" * 32):
        listing = cc.list_controls(MaxResults=5, Filter={"GovernedProviders": [provider]})
        assert listing["Controls"] == [], (
            f"no control governs a {len(provider)}-letter unknown provider, "
            f"yet {len(listing['Controls'])} came back"
        )
        assert "NextToken" not in listing, f"the empty {len(provider)}-letter match carried a NextToken"

    for provider in ("Q", "QJ" * 32 + "Q"):
        got = _refused_with(
            lambda p=provider: cc.list_controls(MaxResults=5, Filter={"GovernedProviders": [p]})
        )
        assert got == _PROVIDER_REFUSAL, (
            f"a {len(provider)}-letter provider: expected {_PROVIDER_REFUSAL!r}, got {got!r}"
        )

    governed = cc.list_controls(MaxResults=5, Filter={"GovernedProviders": ["AWS"]})["Controls"]
    assert governed, "the AWS provider filter should match at least one control"
    stray = [c["Arn"] for c in governed if "AWS" not in c.get("GovernedProviders", [])]
    assert not stray, f"{len(stray)} control(s) returned for provider AWS do not list it as governed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
