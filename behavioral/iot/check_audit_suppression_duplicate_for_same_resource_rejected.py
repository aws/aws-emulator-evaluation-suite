"""audit-suppression-duplicate-for-same-resource-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "audit-suppression-duplicate-for-same-resource-rejected"
GROUP = "audit-suppression"
SERVICES = ["iot"]

_AUDIT_CHECK = "DEVICE_CERTIFICATE_KEY_QUALITY_CHECK"
_CERT_ID = re.compile(r"^[0-9a-f]{64}$")


def _swallow_missing(undo):
    """A cleanup that runs ``undo()``; only a not-found answer is treated as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _refused(fn):
    """The (code, message) a call is refused with; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted and returned {answer!r}")


def _own_certificate(ctx, iot) -> str:
    cert_id = iot.create_keys_and_certificate(setAsActive=False)["certificateId"]
    ctx.on_cleanup(_swallow_missing(lambda: iot.delete_certificate(certificateId=cert_id, forceDelete=True)))
    assert _CERT_ID.match(cert_id), (
        f"certificateId is not 64 lowercase hex digits: {len(cert_id)} chars"
    )
    return cert_id


def _suppress(iot, resource: dict, description: str, token: str) -> None:
    iot.create_audit_suppression(
        checkName=_AUDIT_CHECK,
        resourceIdentifier=resource,
        suppressIndefinitely=True,
        description=description,
        clientRequestToken=token,
    )


def _described(iot, resource: dict) -> str:
    return iot.describe_audit_suppression(checkName=_AUDIT_CHECK, resourceIdentifier=resource)["description"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateAuditSuppression for a check and resource that already have one is refused
    with ResourceAlreadyExistsException and leaves the stored suppression as it was; the same
    request for another resource is accepted, and once the first is deleted it is accepted too."""
    iot = ctx.client("iot")
    held = {"deviceCertificateId": _own_certificate(ctx, iot)}
    other = {"deviceCertificateId": _own_certificate(ctx, iot)}
    ctx.on_cleanup(
        _swallow_missing(lambda: iot.delete_audit_suppression(checkName=_AUDIT_CHECK, resourceIdentifier=held))
    )
    ctx.on_cleanup(
        _swallow_missing(lambda: iot.delete_audit_suppression(checkName=_AUDIT_CHECK, resourceIdentifier=other))
    )

    _suppress(iot, held, "original reason", ctx.unique_name("first-"))
    assert _described(iot, held) == "original reason", f"stored description: {_described(iot, held)!r}"

    second_token = ctx.unique_name("second-")
    code, message = _refused(lambda: _suppress(iot, held, "replacement reason", second_token))
    assert code == "ResourceAlreadyExistsException", f"a second suppression for the same resource gave {code!r}"
    message = message or ""
    head = f"Audit Suppression with checkName={_AUDIT_CHECK} and ResourceIdentifier="
    assert message.startswith(head) and message.endswith(" already exists"), (
        f"the refusal message does not name the audit check as an existing suppression: {message!r}"
    )
    assert held["deviceCertificateId"] in message, f"the refusal message omits the held certificate: {message!r}"
    assert _described(iot, held) == "original reason", (
        f"after the refused request the stored description reads {_described(iot, held)!r}"
    )

    _suppress(iot, other, "replacement reason", ctx.unique_name("twin-"))
    assert _described(iot, other) == "replacement reason", f"twin description: {_described(iot, other)!r}"

    iot.delete_audit_suppression(checkName=_AUDIT_CHECK, resourceIdentifier=held)
    _suppress(iot, held, "replacement reason", second_token)
    assert _described(iot, held) == "replacement reason", (
        f"after the delete the request stored {_described(iot, held)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
