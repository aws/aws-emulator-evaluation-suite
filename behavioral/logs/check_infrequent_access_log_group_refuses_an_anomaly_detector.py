"""infrequent-access-log-group-refuses-an-anomaly-detector."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "infrequent-access-log-group-refuses-an-anomaly-detector"
GROUP = "log-classes"
SERVICES = ['logs']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_group(ctx, logs, prefix: str, **kw) -> str:
    group = ctx.unique_name(prefix)
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK}, **kw)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    return group


def _error(fn) -> tuple[str, str]:
    """The (Code, Message) ``fn`` raises. An unexpected success raises too, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


_STANDARD_ONLY = ("ValidationException", "This operation is only supported on the Standard log class.")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateLogAnomalyDetector naming an INFREQUENT_ACCESS log group is refused and lists no
    detector for it, while a STANDARD twin gets one."""
    logs = ctx.client("logs")
    arn = lambda g: f"arn:aws:logs:{logs.meta.region_name}:{ctx.client('sts').get_caller_identity()['Account']}:log-group:{g}"
    standard = _make_group(ctx, logs, "sim2real-behav-iaad-std-")
    ok = logs.create_log_anomaly_detector(logGroupArnList=[arn(standard)],
                                          detectorName=ctx.unique_name("sim2real-behav-iaad-"),
                                          evaluationFrequency="FIVE_MIN")["anomalyDetectorArn"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_anomaly_detector(anomalyDetectorArn=ok), "ResourceNotFoundException"))

    ia = _make_group(ctx, logs, "sim2real-behav-iaad-ia-", logGroupClass="INFREQUENT_ACCESS")
    holder = {}

    def create():
        holder["arn"] = logs.create_log_anomaly_detector(
            logGroupArnList=[arn(ia)], detectorName=ctx.unique_name("sim2real-behav-iaad-"),
            evaluationFrequency="FIVE_MIN")["anomalyDetectorArn"]
        ctx.on_cleanup(_teardown(lambda: logs.delete_log_anomaly_detector(anomalyDetectorArn=holder["arn"]),
                                 "ResourceNotFoundException"))
        return holder["arn"]

    got = _error(create)
    assert got == _STANDARD_ONLY, (
        f"CreateLogAnomalyDetector on an INFREQUENT_ACCESS group returned {got!r}, expected {_STANDARD_ONLY!r}"
    )
    listed = logs.list_log_anomaly_detectors(filterLogGroupArn=arn(ia))["anomalyDetectors"]
    assert listed == [], f"a detector exists for the INFREQUENT_ACCESS group: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
