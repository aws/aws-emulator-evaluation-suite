"""list-resolver-dnssec-configs-filter-value-length-bounds-rejected."""
from __future__ import annotations

import re

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-resolver-dnssec-configs-filter-value-length-bounds-rejected'
GROUP = 'dnssec-config'
SERVICES = ['route53resolver']

# Resolver appends ' Trace Id: "<X-Ray trace id>"' to the refusals it raises itself.
_TRACE_TAIL = re.compile(r' Trace Id: "1-[0-9a-f]{8}-[0-9a-f]{24}"')
_KEY = "ResourceId"
_BOUNDS = (
    "Member must satisfy constraint: [Member must have length less than or equal to 600, "
    "Member must have length greater than or equal to 1]"
)


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` raises; a success raises with what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _untraced(message: str) -> str:
    """The message with its trailing trace id removed; raise when it carries none."""
    head, sep, tail = message.partition(" Trace Id: ")
    assert sep and _TRACE_TAIL.fullmatch(sep + tail), f"no trailing trace id in {message!r}"
    return head


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Filter values of 1 and 600 characters pass the value length bound and reach the filter-key
    check, while a 601-character value and an empty one are refused by the length bound first.
    """
    # Values under the minimum are sent as written, so the client does not validate them.
    r53r = ctx.client("route53resolver", config=Config(parameter_validation=False))
    at_max = "vpc-" + "5" * 596
    over_max = at_max + "5"
    assert (len(at_max), len(over_max)) == (600, 601)

    def listing(value: str):
        return lambda: r53r.list_resolver_dnssec_configs(
            Filters=[{"Name": _KEY, "Values": [value]}]
        )

    key_refusal = ("InvalidParameterException", f'[RSLVR-01809] The filter key "{_KEY}" is invalid.')
    for value in ("v", at_max):
        code, message = _refused(listing(value))
        got = (code, _untraced(message))
        assert got == key_refusal, f"a {len(value)}-character filter value gave {got!r}"

    got = _refused(listing(over_max))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '[{over_max}]' at 'filters.1.member.values' "
        f"failed to satisfy constraint: {_BOUNDS}",
    )
    assert got == expected, f"a 601-character filter value gave {got!r}"

    got = _refused(listing(""))
    expected = (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'filters.1.member.values' "
        f"failed to satisfy constraint: {_BOUNDS}",
    )
    assert got == expected, f"an empty filter value gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
