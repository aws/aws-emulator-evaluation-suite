"""put-evaluations-batch-size-edge."""
from __future__ import annotations

from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-evaluations-batch-size-edge"
GROUP = "evaluations"
SERVICES = ["config"]

_LIMIT = 100
_STAMP = datetime(2025, 3, 14, 9, 30, tzinfo=timezone.utc)
_HEAD = "1 validation error detected: Value '["
_TAIL = (
    "]' at 'evaluations' failed to satisfy constraint: "
    "Member must have length less than or equal to 100"
)


def _batch(size: int) -> list[dict]:
    """``size`` distinct evaluations of made-up queues, alternating compliance."""
    return [
        {
            "ComplianceResourceType": "AWS::SQS::Queue",
            "ComplianceResourceId": f"batch-edge-queue-{i:03d}",
            "ComplianceType": "COMPLIANT" if i % 2 == 0 else "NON_COMPLIANT",
            "OrderingTimestamp": _STAMP,
        }
        for i in range(size)
    ]


def _refusal(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], status, err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutEvaluations takes at most 100 evaluations: a test-mode batch of exactly 100 is accepted
    with no failed evaluations, and a batch of 101 is refused as a length violation on the list.

    Reference: https://docs.aws.amazon.com/config/latest/APIReference/API_PutEvaluations.html
    """
    cfg = ctx.client("config")
    token = "batch-edge-result-token"

    at_limit = cfg.put_evaluations(Evaluations=_batch(_LIMIT), ResultToken=token, TestMode=True)
    status = at_limit["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a batch of {_LIMIT} answered HTTP {status!r}, expected 200"
    failed = at_limit.get("FailedEvaluations")
    assert failed == [], f"a batch of {_LIMIT} reported failed evaluations {failed!r}, expected []"

    code, status, msg = _refusal(
        lambda: cfg.put_evaluations(
            Evaluations=_batch(_LIMIT + 1), ResultToken=token, TestMode=True
        )
    )
    assert code == "ValidationException", f"a batch of {_LIMIT + 1} was refused with {code!r}"
    assert status == 400, f"a batch of {_LIMIT + 1} was refused with HTTP {status!r}, expected 400"
    # The value between the brackets renders each submitted evaluation, which varies by service.
    assert msg.startswith(_HEAD) and msg.endswith(_TAIL), (
        f"a batch of {_LIMIT + 1} was refused with message {msg[:120]!r}...{msg[-160:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
