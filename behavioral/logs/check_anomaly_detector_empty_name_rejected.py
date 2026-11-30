"""anomaly-detector-empty-name-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'anomaly-detector-empty-name-rejected'
GROUP = 'validation'
SERVICES = ['logs']

_LENGTH_CLAUSE = (
    "Value at 'detectorName' failed to satisfy constraint: "
    "Member must have length greater than or equal to 1"
)
_PATTERN_CLAUSE = (
    "Value at 'detectorName' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: [\\.\\-_/#A-Za-z0-9]+"
)


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _detectors_on(logs, group_arn: str) -> list[dict]:
    found, token = [], None
    while True:
        kwargs = {"filterLogGroupArn": group_arn}
        if token:
            kwargs["nextToken"] = token
        page = logs.list_log_anomaly_detectors(**kwargs)
        found.extend(page.get("anomalyDetectors", []))
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An anomaly detector named with the empty string is refused and none is created on the
    log group, while a one-character name, the shortest legal one, creates a detector under it.
    """
    logs = ctx.client("logs")
    # The empty name must reach the service: the SDK would refuse it locally.
    unchecked = ctx.client("logs", config=Config(parameter_validation=False))

    group = ctx.unique_name("sim2real-behav-logs-detname-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"

    code, message = _refusal(lambda: unchecked.create_log_anomaly_detector(
        logGroupArnList=[group_arn], detectorName="", evaluationFrequency="ONE_HOUR",
        tags={"sim2real": CHECK},
    ))
    assert code == "InvalidParameterException", f"an empty detectorName was refused with {code!r}"
    # Both constraint clauses are reported, in either order.
    head, _, clauses = message.partition(": ")
    message = f"{head}: " + "; ".join(sorted(clauses.split("; ")))
    expected = "2 validation errors detected: " + "; ".join(sorted([_LENGTH_CLAUSE, _PATTERN_CLAUSE]))
    assert message == expected, f"refusal message, clauses sorted, was {message!r}"

    arn = logs.create_log_anomaly_detector(
        logGroupArnList=[group_arn], detectorName="d", evaluationFrequency="ONE_HOUR",
        tags={"sim2real": CHECK},
    )["anomalyDetectorArn"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_anomaly_detector(anomalyDetectorArn=arn),
                             "ResourceNotFoundException"))

    got = logs.get_log_anomaly_detector(anomalyDetectorArn=arn)
    assert got["detectorName"] == "d", f"the detector reads back as {got['detectorName']!r}"
    assert got["logGroupArnList"] == [group_arn], (
        f"the detector watches {got['logGroupArnList']!r}, not the one log group it was given"
    )

    # Wait for the list index to show the new detector; once it does, the listing is current, so
    # a detector the refused create left behind would show beside it.
    deadline = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 30.0))
    listed = _detectors_on(logs, group_arn)
    while arn not in [d["anomalyDetectorArn"] for d in listed]:
        if time.monotonic() >= deadline:
            raise AssertionError("timed out waiting for the new detector to list on its log group")
        time.sleep(2)
        listed = _detectors_on(logs, group_arn)
    assert [d["anomalyDetectorArn"] for d in listed] == [arn], (
        f"the log group lists {len(listed)} detector(s); beside the one-character one, the refused "
        f"create left: {[d for d in listed if d['anomalyDetectorArn'] != arn]!r}"
    )
    assert listed[0]["detectorName"] == "d", f"listed under {listed[0]['detectorName']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
