"""quota-share-idle-strategy-outside-fifo-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'quota-share-idle-strategy-outside-fifo-rejected'
GROUP = 'scheduling-policy-validation'
SERVICES = ['batch']

_ARN = re.compile(r"arn:aws[a-z-]*:batch:[a-z0-9-]+:\d{12}:scheduling-policy/[A-Za-z0-9_-]{1,128}")
_TRAILER = re.compile(r", RequestId: [0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_UNSUPPORTED = (
    "Error executing request, Exception : "
    "Idle resource assignment strategy must be one of [FIFO]."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises. An unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _without_request_id(message: str) -> str:
    """The message with its per-request ``, RequestId: <uuid>`` trailer removed."""
    match = _TRAILER.search(message)
    assert match and match.end() == len(message), (
        f"message does not end in a RequestId trailer: {message!r}"
    )
    return message[: match.start()]


def _strategy(batch, arn: str):
    found = batch.describe_scheduling_policies(arns=[arn])["schedulingPolicies"]
    assert len(found) == 1, f"describing the policy returned {len(found)} entries: {found!r}"
    return (found[0].get("quotaSharePolicy") or {}).get("idleResourceAssignmentStrategy")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateSchedulingPolicy refuses an idleResourceAssignmentStrategy other than FIFO with a
    ClientException naming the allowed set, leaves the stored strategy as it was, and accepts FIFO.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_QuotaSharePolicy.html
    """
    batch = ctx.client("batch")
    name = ctx.unique_name("sim2real-behav-batch-qsp-")

    created = batch.create_scheduling_policy(
        name=name,
        quotaSharePolicy={"idleResourceAssignmentStrategy": "FIFO"},
        tags={"sim2real": CHECK},
    )
    arn = created["arn"]
    ctx.on_cleanup(_teardown(lambda a=arn: batch.delete_scheduling_policy(arn=a)))
    assert _ARN.fullmatch(arn) and arn.endswith(f"/{name}"), (
        f"CreateSchedulingPolicy returned an ARN of unexpected form: {arn!r}"
    )
    assert _strategy(batch, arn) == "FIFO", "a new policy did not read back with strategy FIFO"

    code, message = _refusal(
        lambda: batch.update_scheduling_policy(
            arn=arn, quotaSharePolicy={"idleResourceAssignmentStrategy": "LIFO"}
        )
    )
    assert code == "ClientException", f"strategy LIFO was refused with {code!r}: {message!r}"
    assert _without_request_id(message) == _UNSUPPORTED, (
        f"strategy LIFO was refused with message {message!r}"
    )

    after_refusal = _strategy(batch, arn)
    assert after_refusal == "FIFO", (
        f"after the refused update the policy reads strategy {after_refusal!r}, expected 'FIFO'"
    )

    batch.update_scheduling_policy(
        arn=arn, quotaSharePolicy={"idleResourceAssignmentStrategy": "FIFO"}
    )
    after_update = _strategy(batch, arn)
    assert after_update == "FIFO", (
        f"after updating with FIFO the policy reads strategy {after_update!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
