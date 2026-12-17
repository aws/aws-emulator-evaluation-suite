"""dnssec-config-update-resource-id-length-edge."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'dnssec-config-update-resource-id-length-edge'
GROUP = 'validation'
SERVICES = ['route53resolver']

# A VPC-shaped id that no account can hold: 64 characters, the documented maximum.
_AT_MAX = "vpc-" + "a1b2c3d4e5f60718" * 3 + "a1b2c3d4e5f6"
_PAST_MAX = _AT_MAX + "9"
_DENIED_HEAD = '[RSLVR-01803] Access to resource is denied. Trace Id: "'
# An X-Ray trace id: version 1, eight hex digits of epoch seconds, 24 hex digits.
_TRACE_ID = re.compile(r"1-[0-9a-f]{8}-[0-9a-f]{24}")


def _refusal(fn) -> tuple[str, int, str]:
    """Code, HTTP status and message of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], status, err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateResolverDnssecConfig refuses a ResourceId one character past its 64-character maximum
    as a validation error, while a 64-character id passes validation and is refused at lookup.
    """
    r53r = ctx.client("route53resolver")
    assert len(_AT_MAX) == 64 and len(_PAST_MAX) == 65, (
        f"id lengths are {len(_AT_MAX)!r} and {len(_PAST_MAX)!r}"
    )

    code, status, message = _refusal(
        lambda: r53r.update_resolver_dnssec_config(ResourceId=_PAST_MAX, Validation="ENABLE")
    )
    assert (code, status) == ("ValidationException", 400), (
        f"a 65-character ResourceId gave {code!r} with HTTP {status!r}"
    )
    assert message == (
        f"1 validation error detected: Value '{_PAST_MAX}' at 'resourceId' failed to satisfy "
        "constraint: Member must have length less than or equal to 64"
    ), f"a 65-character ResourceId gave the message {message!r}"

    code, status, message = _refusal(
        lambda: r53r.update_resolver_dnssec_config(ResourceId=_AT_MAX, Validation="ENABLE")
    )
    # The trace id between the fixed head and the closing quote differs on every request.
    trace = message[len(_DENIED_HEAD):-1] if message.endswith('"') else ""
    assert _TRACE_ID.fullmatch(trace), (
        f"the refusal for a 64-character ResourceId carries no trace id: {message!r}"
    )
    assert (code, status, message) == (
        "AccessDeniedException", 400, f'{_DENIED_HEAD}{trace}"'
    ), f"a 64-character ResourceId naming no VPC gave {code!r} with HTTP {status!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
