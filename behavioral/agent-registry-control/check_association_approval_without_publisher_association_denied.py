"""association-approval-without-publisher-association-denied."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "association-approval-without-publisher-association-denied"
GROUP = "publisher-association"
SERVICES = ["agent-registry-control"]

_RECORD_ARN = re.compile(r"^arn:aws[a-z-]*:agent-registry:[a-z0-9-]+:\d{12}:registry/[a-zA-Z0-9]{12,16}/record/[a-zA-Z0-9]{12}$")
_READY_CAP_S = 240.0


def _refusal(call):
    """(code, message) of the ClientError call() raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _until(ctx, read, settled, what: str):
    """read() until settled(value) is true, within the run's remaining time."""
    left = ctx.time_left()
    limit = _READY_CAP_S if left is None else max(5.0, min(_READY_CAP_S, left - 5.0))
    stop = time.monotonic() + limit
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached in {limit:.0f}s; last read {value!r}")
        time.sleep(2)


def _missing(read):
    """A read that answers True once the resource reports not found."""
    def probe() -> bool:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    return probe


def _remove(ctx, delete, read, what: str):
    """Delete a resource, tolerating not-found, then wait until reads report it gone."""
    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _until(ctx, _missing(read), bool, f"{what} gone")

    return undo


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A curator decision on a registry record the caller never associated with a publisher is
    denied, while removing that record's (absent) association is accepted for the same caller, and
    the record keeps moving through its own approval workflow.
    """
    arc = ctx.client("agent-registry-control")

    registry_arn = arc.create_registry(name=ctx.unique_name("sim2real-curation-"))["registryArn"]
    ctx.on_cleanup(_remove(ctx, lambda: arc.delete_registry(registryId=registry_arn),
                           lambda: arc.get_registry(registryId=registry_arn), "registry"))
    registry_shape = re.compile(
        rf"^arn:aws[a-z-]*:agent-registry:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        r":registry/([a-zA-Z0-9]{12,16})$"
    )
    registry_match = registry_shape.match(registry_arn)
    assert registry_match, f"registryArn {registry_arn!r} is not a registry ARN in this account and Region"
    registry_id = registry_match.group(1)
    _until(ctx, lambda: arc.get_registry(registryId=registry_id)["status"],
           lambda s: s == "READY", "registry READY")

    record_arn = arc.create_registry_record(
        registryId=registry_id, name=ctx.unique_name("sim2real-entry-"),
        recordType="CUSTOM", descriptors={"custom": {"data": '{"kind": "tool"}'}},
    )["recordArn"]
    assert _RECORD_ARN.match(record_arn), f"recordArn {record_arn!r} is not a registry record ARN"
    record_id = record_arn.rsplit("/", 1)[-1]
    ctx.on_cleanup(_remove(
        ctx, lambda: arc.delete_registry_record(registryId=registry_id, recordId=record_id),
        lambda: arc.get_registry_record(registryId=registry_id, recordId=record_id), "record",
    ))
    _until(ctx, lambda: arc.get_registry_record(registryId=registry_id, recordId=record_id)["status"],
           lambda s: s == "DRAFT", "record DRAFT")

    removed = arc.disassociate_publisher(recordArn=record_arn)
    assert removed["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"removing the record's absent association answered {removed['ResponseMetadata']['HTTPStatusCode']}"
    )

    code, message = _refusal(lambda: arc.update_publisher_association_approval_status(
        recordArn=record_arn, approvalStatus="APPROVED", approvalStatusReason="meets the bar",
    ))
    assert code == "AccessDeniedException", f"a decision with no association gave {code!r}: {message!r}"
    assert message == "Access denied.", f"a decision with no association was refused with {message!r}"

    status = arc.get_registry_record(registryId=registry_id, recordId=record_id)["status"]
    assert status == "DRAFT", f"the refused decision moved the record to {status!r}"

    submitted = arc.submit_registry_record_for_approval(registryId=registry_id, recordId=record_id)
    assert submitted["status"] == "PENDING_APPROVAL", f"submission left the record {submitted['status']!r}"
    _until(ctx, lambda: arc.get_registry_record(registryId=registry_id, recordId=record_id)["status"],
           lambda s: s == "PENDING_APPROVAL", "record PENDING_APPROVAL on read")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
