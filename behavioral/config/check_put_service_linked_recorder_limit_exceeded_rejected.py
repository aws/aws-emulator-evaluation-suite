"""put-service-linked-recorder-limit-exceeded-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-service-linked-recorder-limit-exceeded-rejected"
GROUP = "error-semantics"
SERVICES = ["config"]

_WITHDRAWN_PRINCIPAL = "securityhub.amazonaws.com"
_SUPPORTED_PRINCIPAL = "observabilityadmin.amazonaws.com"
_CONFLICT_MESSAGE = (
    "A service-linked configuration recorder with the specified service principal already exists."
)
_UNKNOWN_PRINCIPAL_MESSAGE = (
    "The service principal of the configuration recorder you entered cannot be found. "
    "Verify the configuration recorder service principal, and try again."
)


# sweep:never — AWS withdrew the subject: the capability is withdrawn or closed to new accounts, so the check asserts AWS's refusal.
# An emulator that implements the API fails it, so it is not scored.
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:config-service-linked-recorder", "sweep:never")
def run(ctx) -> None:
    """A second PutServiceLinkedConfigurationRecorder for observabilityadmin.amazonaws.com fails with
    ConflictException and its exact message and adds no recorder, whoever owns the first; securityhub.amazonaws.com,
    which the developer guide lists, fails with ValidationException and its exact message."""
    config = ctx.client("config")

    # The account holds at most one recorder per service principal, and another caller (an
    # observabilityadmin telemetry setup) may already own it. The subject is whichever recorder
    # holds the principal: this check creates one only when none is listed, and deletes only its own.
    held = _principal_recorders(config, _SUPPORTED_PRINCIPAL)
    owned = not held
    if owned:
        arn = config.put_service_linked_configuration_recorder(
            ServicePrincipal=_SUPPORTED_PRINCIPAL,
            Tags=[{"Key": "sim2real-check", "Value": CHECK}],
        )["Arn"]
    else:
        assert len(held) == 1, f"expected at most one {_SUPPORTED_PRINCIPAL} recorder, found {held!r}"
        arn = held[0]["arn"]
    deleted = {"done": not owned}

    def _cleanup():
        if not deleted["done"]:
            _best_effort_delete(config, _SUPPORTED_PRINCIPAL)

    ctx.on_cleanup(_cleanup)

    # Counts are scoped to the principal: recorders for other principals, and customer-managed
    # recorders, are written by other callers in the same account.
    before_count = len(_principal_recorders(config, _SUPPORTED_PRINCIPAL))
    assert before_count == 1, f"expected one {_SUPPORTED_PRINCIPAL} recorder before the duplicate, found {before_count}"

    # Break exactly one thing: create a second recorder for the same principal that
    # already has one.
    code, message = _error(
        lambda: config.put_service_linked_configuration_recorder(ServicePrincipal=_SUPPORTED_PRINCIPAL)
    )
    assert code == "ConflictException", (
        f"expected ConflictException creating a duplicate {_SUPPORTED_PRINCIPAL} recorder, got {code!r}"
    )
    assert message == _CONFLICT_MESSAGE, f"expected {_CONFLICT_MESSAGE!r}, got {message!r}"

    # The effect is absent: no duplicate recorder was created, and the original one
    # is unchanged.
    after = _principal_recorders(config, _SUPPORTED_PRINCIPAL)
    assert len(after) == before_count, (
        f"expected {before_count} {_SUPPORTED_PRINCIPAL} recorder(s) after the rejected duplicate, "
        f"found {len(after)}"
    )
    assert any(s["arn"] == arn and s.get("servicePrincipal") == _SUPPORTED_PRINCIPAL for s in after), (
        f"expected the original {_SUPPORTED_PRINCIPAL} recorder {arn!r} to remain listed, "
        f"unchanged, in {after!r}"
    )

    # Restore: delete the recorder this check created and show the identical create call
    # succeeds again once the conflict is cleared. A recorder another caller owns is never deleted.
    if owned:
        config.delete_service_linked_configuration_recorder(ServicePrincipal=_SUPPORTED_PRINCIPAL)
        deleted["done"] = True
        remaining = _principal_recorders(config, _SUPPORTED_PRINCIPAL)
        assert remaining == [], f"expected no {_SUPPORTED_PRINCIPAL} recorder after delete, found {remaining}"
        recreated = config.put_service_linked_configuration_recorder(ServicePrincipal=_SUPPORTED_PRINCIPAL)
        assert recreated.get("Arn"), "expected the identical create call to succeed again once the conflict was cleared"
        deleted["done"] = False  # the cleanup above must delete this second recorder too

    # The withdrawal: securityhub.amazonaws.com is documented as supported, but a direct create is
    # rejected -- and it must be the SPECIFIC ValidationException, not the ConflictException the
    # supported principal above returns on a duplicate.
    withdrawn_code, withdrawn_message = _error(
        lambda: config.put_service_linked_configuration_recorder(ServicePrincipal=_WITHDRAWN_PRINCIPAL)
    )
    assert withdrawn_code == "ValidationException", (
        f"expected ValidationException creating a {_WITHDRAWN_PRINCIPAL} recorder, got {withdrawn_code!r}"
    )
    assert withdrawn_message == _UNKNOWN_PRINCIPAL_MESSAGE, (
        f"expected {_UNKNOWN_PRINCIPAL_MESSAGE!r}, got {withdrawn_message!r}"
    )

    # Effect-absent: the rejected call never created a securityhub.amazonaws.com
    # recorder.
    listed = _principal_recorders(config, _WITHDRAWN_PRINCIPAL)
    assert listed == [], f"expected no {_WITHDRAWN_PRINCIPAL} recorder to exist, found {listed!r}"


def _error(fn):
    """Call fn(); return the (code, message) of the ClientError it raises. An unexpected
    success raises, so a target that accepts what AWS refuses fails loudly."""
    try:
        result = fn()
    except ClientError as e:
        return e.response["Error"]["Code"], e.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded and returned {result!r}")


def _principal_recorders(config, principal):
    """Every listed configuration recorder for principal, across pages."""
    found = []
    token = None
    while True:
        page = config.list_configuration_recorders(**({"NextToken": token} if token else {}))
        found += [s for s in page.get("ConfigurationRecorderSummaries", []) if s.get("servicePrincipal") == principal]
        token = page.get("NextToken")
        if not token:
            return found


def _best_effort_delete(config, principal) -> None:
    try:
        config.delete_service_linked_configuration_recorder(ServicePrincipal=principal)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchConfigurationRecorderException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
