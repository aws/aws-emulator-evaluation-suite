"""enable-security-hub-double-enable-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enable-security-hub-double-enable-rejected"
GROUP = "overly-permissive"
SERVICES = ["securityhub"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:securityhub")
def run(ctx) -> None:
    """A second EnableSecurityHub call on an already-enabled hub is rejected with ResourceConflictException."""
    sh = ctx.client("securityhub")

    # Ensure the hub is enabled first. Its outcome (success vs. already-enabled conflict)
    # depends on account history and is NOT the graded assertion -- it only establishes
    # the deterministic precondition for the check below. A hub this call turns on is turned
    # off again in cleanup; a hub that was already on is adopted and left on.
    try:
        sh.enable_security_hub(EnableDefaultStandards=False)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceConflictException":
            raise
    else:
        ctx.on_cleanup(lambda: _disable_hub(sh))

    hub = sh.describe_hub()
    assert hub.get("HubArn"), f"expected hub to be enabled and describable, got {hub!r}"

    # The one graded, deterministic outcome: with the hub now guaranteed enabled,
    # enabling it again must always be rejected.
    code2, message2 = _error(lambda: sh.enable_security_hub(EnableDefaultStandards=False))
    assert code2 == "ResourceConflictException", f"expected ResourceConflictException, got {code2}"
    expected = "Account is already subscribed to Security Hub"
    assert message2 == expected, f"expected message {expected!r}, got {message2!r}"

    # Positive control: the hub is unaffected and still describable/enabled.
    hub2 = sh.describe_hub()
    assert hub2.get("HubArn") == hub["HubArn"], (
        f"hub identity changed after the rejected double-enable: expected {hub['HubArn']!r}, "
        f"got {hub2.get('HubArn')!r}"
    )


def _error(fn):
    """Call fn(); return its botocore (code, message). An unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"real AWS rejects this call, but it SUCCEEDED and returned {result!r}")


def _disable_hub(sh):
    """Turn the hub off, then let its teardown settle: a hub enabled again within a second or two
    of a disable can answer its first imports as unsubscribed, or drop them."""
    sh.disable_security_hub()
    # fixed-wait: DisableSecurityHub reports no completion; this settles the teardown, not a graded time
    time.sleep(10)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
