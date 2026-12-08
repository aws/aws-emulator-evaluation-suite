"""update-trust-id-outside-its-pattern-rejected-before-lookup."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-trust-id-outside-its-pattern-rejected-before-lookup"
GROUP = "trusts"
SERVICES = ["ds"]


def _refused(fn) -> tuple[str, str, str]:
    """(code, message, request id) of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"UpdateTrust was accepted, answering keys {sorted(result)!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTrust refuses a TrustId outside ^t-[0-9a-f]{10}$ as invalid input, while its legal
    neighbour, a well-formed id no trust has, passes validation and is refused as a missing trust.

    Reference: https://docs.aws.amazon.com/directoryservice/latest/devguide/API_UpdateTrust.html
    """
    ds = ctx.client("ds")
    absent = "t-" + uuid.uuid4().hex[:10]
    code, message, rid = _refused(lambda: ds.update_trust(TrustId=absent, SelectiveAuth="Enabled"))
    assert code == "EntityDoesNotExistException", f"well-formed unknown TrustId: got code {code!r}"
    assert message.startswith(f"Trust: {absent} does not exist") and message.endswith(rid), (
        f"well-formed unknown TrustId: the message must name the trust as missing, got {message!r}"
    )

    malformed = "t-" + uuid.uuid4().hex[:9] + "z"
    code, message, rid = _refused(lambda: ds.update_trust(TrustId=malformed, SelectiveAuth="Enabled"))
    assert code == "ValidationException", f"TrustId outside the pattern: got code {code!r}"
    assert message.startswith(f"1 validation error detected: Value '{malformed}' at 'trustId'") and (
        message.endswith("Member must satisfy regular expression pattern: ^t-[0-9a-f]{10}$")
    ), f"TrustId outside the pattern: the message must name the member and its pattern, got {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
