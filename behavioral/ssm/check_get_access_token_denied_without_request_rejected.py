"""get-access-token-denied-without-request-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "get-access-token-denied-without-request-rejected"
GROUP = "overly-permissive"
SERVICES = ["ssm"]

_JITA_NOT_ENABLED = "Just-In-Time Node Access service is not enabled in this account."


# sweep:never — SSM cloud connector and just-in-time access calls run only attended.
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """With just-in-time node access not enabled, StartAccessRequest and GetAccessToken both fail
    with ValidationException and the exact not-enabled message, and hand out no credentials;
    DescribeInstanceInformation still answers."""
    ssm = ctx.client("ssm")

    # Positive control: the client/credentials are healthy for ordinary SSM calls,
    # independent of the just-in-time access feature gate exercised below.
    control = ssm.describe_instance_information(MaxResults=5)
    assert control["ResponseMetadata"]["HTTPStatusCode"] == 200

    # Negative axis 1: GetAccessToken for a well-formed AccessRequestId that was never
    # created must never hand back credentials -- it must be refused with the account's
    # actual just-in-time-access gate error, not a generic/absent code.
    unknown_id = "oi-" + "0" * 12
    code1, msg1 = _error_code(lambda: ssm.get_access_token(AccessRequestId=unknown_id))
    assert code1 == "ValidationException", (
        f"GetAccessToken for a never-created request id: expected ValidationException, "
        f"got code={code1!r} message={msg1!r}"
    )
    assert msg1 == _JITA_NOT_ENABLED, (
        f"GetAccessToken ValidationException message does not name the just-in-time "
        f"access feature gate: {msg1!r}"
    )

    # Negative axis 2: StartAccessRequest itself must be refused by the SAME feature gate,
    # not a request-shape artifact -- so the target list is always non-empty even though no
    # real managed node is required to observe the account-level refusal.
    targets = [{"Key": "InstanceIds", "Values": ["i-" + "0" * 17]}]
    code2, msg2 = _error_code(
        lambda: ssm.start_access_request(
            Reason="sim2real behavioral fidelity check - never approved", Targets=targets
        )
    )
    assert code2 == "ValidationException", (
        f"StartAccessRequest: expected ValidationException (just-in-time node access not "
        f"enabled), got code={code2!r} message={msg2!r}"
    )
    assert msg2 == _JITA_NOT_ENABLED, (
        f"StartAccessRequest ValidationException message does not name the just-in-time "
        f"access feature gate: {msg2!r}"
    )


def _error_code(fn):
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as err:
        error = err.response["Error"]
        return error["Code"], error.get("Message")
    raise AssertionError(f"expected a ClientError, but the call SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
