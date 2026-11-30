"""get-access-token-nonexistent-request-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-access-token-nonexistent-request-rejected"
GROUP = "overly-permissive"
SERVICES = ["ssm"]

_JITA_NOT_ENABLED = "Just-In-Time Node Access service is not enabled in this account."


# sweep:never — SSM cloud connector and just-in-time access calls run only attended.
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """GetAccessToken fails with ValidationException for a well-formed unknown id (the exact just-in-time
    not-enabled message) and for a malformed id (the exact pattern message): two different messages for one
    code."""
    ssm = ctx.client("ssm")

    # Positive control: the caller's own credentials can drive SSM at all, so the two
    # rejections below are specific to GetAccessToken's own validation, not a dead client.
    resp = ssm.describe_instance_information(MaxResults=5)
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200, resp

    well_formed_but_unissued = "oi-" + "0" * 12
    code, msg = _error_code(lambda: ssm.get_access_token(AccessRequestId=well_formed_but_unissued))
    assert code == "ValidationException", f"well-formed/unissued id: GOT code={code!r} msg={msg!r}"
    assert msg == _JITA_NOT_ENABLED, (
        f"well-formed/unissued id: expected the account-level JIT-node-access gate to name "
        f"itself in the message, GOT msg={msg!r}"
    )

    malformed = "not-a-real-access-request-id"
    code2, msg2 = _error_code(lambda: ssm.get_access_token(AccessRequestId=malformed))
    assert code2 == "ValidationException", f"malformed id: GOT code={code2!r} msg={msg2!r}"
    assert msg2 == (
        "1 validation error detected: Value at 'accessRequestId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: ^(oi)-[0-9a-f]{12}$"
    ), (
        f"malformed id: expected a shape/pattern validation message distinct from the "
        f"JIT-node-access gate above, GOT msg={msg2!r}"
    )
    assert (msg or "") != (msg2 or ""), (
        "the two rejections carry an IDENTICAL message, which means this account can no "
        f"longer distinguish shape validation from the account-gate rejection: {msg!r}"
    )


def _error_code(fn):
    try:
        result = fn()
    except ClientError as e:
        err = e.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(
        f"GetAccessToken unexpectedly SUCCEEDED for a bad AccessRequestId; response keys={sorted(result.keys())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

