"""compliance-items-filter-type-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'compliance-items-filter-type-outside-enum-rejected'
GROUP = 'compliance'
SERVICES = ['ssm']

# The modeled comparison types, and the mixed-case neighbour the check sends; a refusal names each.
_REQUIRED = {"EQUAL", "NOT_EQUAL", "BEGIN_WITH", "LESS_THAN", "GREATER_THAN", "Equal"}
_NODE = "i-0123456789abcdef0"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the filter was expected to be refused but was answered: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A compliance filter Type outside the closed set is refused naming the modeled values and
    the accepted alias Equal, while EQUAL and Equal answer an empty list for a node with no data.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_ComplianceStringFilter.html
    """
    ssm = ctx.client("ssm")
    ctype = "Custom:" + ctx.unique_name("sim2real-ctype-")

    def query(kind):
        return ssm.list_compliance_items(
            ResourceIds=[_NODE],
            ResourceTypes=["ManagedInstance"],
            Filters=[{"Key": "ComplianceType", "Values": [ctype], "Type": kind}],
        )

    for kind in ("EQUAL", "Equal"):
        items = query(kind)["ComplianceItems"]
        assert items == [], f"Type {kind!r} on a node with no compliance data listed {items!r}"

    for bad in ("CONTAINS", "equal"):
        code, msg = _refusal(lambda bad=bad: query(bad))
        assert code == "ValidationException", f"Type {bad!r} was refused with {code!r}: {msg!r}"
        head = (
            f"1 validation error detected: Value '{bad}' at 'filters.1.member.type' failed to "
            "satisfy constraint: Member must satisfy enum value set: ["
        )
        # The accepted values are listed in no documented order and may carry further aliases.
        listed = msg[len(head):-1].split(", ") if msg.startswith(head) else []
        assert msg == head + ", ".join(listed) + "]", (
            f"Type {bad!r} was refused with message {msg!r}, expected it to read {head!r}...']'"
        )
        assert bad not in listed, f"Type {bad!r} was refused yet listed as accepted: {msg!r}"
        missing = sorted(_REQUIRED - set(listed))
        assert not missing, f"Type {bad!r} was refused naming {msg!r}, which omits {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
