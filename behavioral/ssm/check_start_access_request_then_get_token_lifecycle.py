"""start-access-request-then-get-token-lifecycle."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-access-request-then-get-token-lifecycle"
GROUP = "error-semantics"
SERVICES = ["ssm"]


# sweep:never — SSM cloud connector and just-in-time access calls run only attended.
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """With just-in-time node access not enabled, StartAccessRequest and GetAccessToken both fail
    with ValidationException and the same not-enabled message, and ListDocuments answers."""
    ssm = ctx.client("ssm")

    # positive control: the client can reach the SSM API and issue ordinary calls fine, so the
    # refusal below is specific to just-in-time node access, not a broken client/endpoint.
    control = ssm.list_documents(MaxResults=5)
    assert "DocumentIdentifiers" in control

    start_code, start_message = _error_code_and_message(
        lambda: ssm.start_access_request(
            Reason="sim2real-behavioral lifecycle check",
            Targets=[{"Key": "InstanceIds", "Values": ["i-0000000000000000"]}],
        )
    )
    assert start_code == "ValidationException", (
        f"expected ValidationException (just-in-time node access not enabled), got {start_code}"
    )
    assert "not enabled" in (start_message or "").lower(), (
        f"expected an enablement-specific message, got: {start_message!r}"
    )

    # effect-absent, at an independent operation: StartAccessRequest never created a request, so
    # GetAccessToken on a pattern-valid but never-issued id must hit the SAME account-wide gate --
    # not ResourceNotFoundException (which would mean the id lookup ran) and not credentials for a
    # request that was never created.
    fake_access_request_id = "oi-" + uuid.uuid4().hex[:12]
    token_code, token_message = _error_code_and_message(
        lambda: ssm.get_access_token(AccessRequestId=fake_access_request_id)
    )
    assert token_code == "ValidationException", (
        f"expected ValidationException (just-in-time node access not enabled), got {token_code}"
    )
    assert "not enabled" in (token_message or "").lower(), (
        f"expected an enablement-specific message, got: {token_message!r}"
    )

    assert start_message == token_message, (
        "expected StartAccessRequest and GetAccessToken to report the identical enablement "
        f"error, got {start_message!r} vs {token_message!r}"
    )


def _error_code_and_message(fn):
    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message")
    raise AssertionError("expected a ClientError but the call succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
