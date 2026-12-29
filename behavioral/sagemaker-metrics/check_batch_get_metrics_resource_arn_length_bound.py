"""batch-get-metrics-resource-arn-length-bound."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-get-metrics-resource-arn-length-bound'
GROUP = 'validation'
SERVICES = ['sagemaker-metrics']

_ARN_MAX = 2048
# The longest ARN BatchGetMetrics serves and the shortest it refuses as invalid; the lengths
# between them answer a server error, so neither neighbour is asserted.
_SERVED_MAX = 228
_REFUSED_MIN = 1601


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _query(arn: str) -> dict:
    return {
        "MetricName": "gradient-norm",
        "ResourceArn": arn,
        "MetricStat": "Last",
        "Period": "IterationNumber",
        "XAxisType": "IterationNumber",
    }


def _padded_arn(prefix: str, length: int) -> str:
    """A trial-component ARN of exactly ``length`` characters under ``prefix``."""
    return prefix + "p" * (length - len(prefix))


def _refusal(fn) -> tuple[int, str, str]:
    """The status, Error.Code and message ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"),
                err.get("Message"))
    raise AssertionError(f"expected the request to be refused, but it answered {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchGetMetrics serves a trial-component ARN of up to 228 characters and refuses a whole
    request whose ResourceArn is 1601 characters or longer, so the model's documented maximum of
    2048 is itself refused, as is 2049.
    """
    sm = ctx.client("sagemaker")
    metrics = ctx.client("sagemaker-metrics")
    name = ctx.unique_name("sim2real-behav-smm-").lower()

    own_arn = sm.create_trial_component(
        TrialComponentName=name, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TrialComponentArn"]
    ctx.on_cleanup(_teardown(lambda: sm.delete_trial_component(TrialComponentName=name),
                             "ResourceNotFound"))
    assert own_arn.endswith(f":experiment-trial-component/{name}"), (
        f"CreateTrialComponent returned an ARN of unexpected form: {own_arn!r}"
    )

    put = metrics.batch_put_metrics(
        TrialComponentName=name,
        MetricData=[{"MetricName": "gradient-norm", "Timestamp": time.time(), "Step": 0,
                     "Value": 3.75}],
    )
    assert put.get("Errors", []) == [], f"BatchPutMetrics reported errors: {put.get('Errors')!r}"

    prefix = own_arn[: own_arn.index("/") + 1]
    neighbour = prefix + "n" * 121
    served_edge = _padded_arn(prefix, _SERVED_MAX)
    refused_edge = _padded_arn(prefix, _REFUSED_MIN)
    at_limit = _padded_arn(prefix, _ARN_MAX)
    over_limit = _padded_arn(prefix, _ARN_MAX + 1)
    assert [len(a) for a in (served_edge, refused_edge, at_limit, over_limit)] == [
        _SERVED_MAX, _REFUSED_MIN, _ARN_MAX, _ARN_MAX + 1]

    # Ingested metrics become readable shortly after the put; poll the own-ARN query.
    left = ctx.time_left()
    cap = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        results = metrics.batch_get_metrics(
            MetricQueries=[_query(own_arn), _query(neighbour), _query(served_edge)]
        )["MetricQueryResults"]
        if results and results[0].get("MetricValues") or time.monotonic() > deadline:
            break
        time.sleep(2)

    assert len(results) == 3, f"expected one result per query, got {results!r}"
    own, other, edge = results
    assert own["Status"] == "Complete" and own["MetricValues"] == [3.75], (
        f"the trial component's own query returned {own!r}, expected Complete with [3.75]"
    )
    assert own["XAxisValues"] == [0], f"own query x-axis was {own['XAxisValues']!r}, expected [0]"
    assert other["Status"] == "Complete" and other["MetricValues"] == [], (
        f"an ARN naming an unused 121-character trial component answered {other!r}, "
        f"expected Complete and empty"
    )
    assert edge["Status"] == "Complete" and edge["MetricValues"] == [], (
        f"a {_SERVED_MAX}-character trial-component ARN answered {edge!r}, expected Complete "
        f"and empty"
    )

    for arn in (refused_edge, at_limit, over_limit):
        got = _refusal(
            lambda a=arn: metrics.batch_get_metrics(MetricQueries=[_query(own_arn), _query(a)])
        )
        assert got == (400, "ValidationException", "Invalid SageMaker ARN"), (
            f"a request holding a {len(arn)}-character ResourceArn answered {got!r}, expected "
            f"(400, 'ValidationException', 'Invalid SageMaker ARN')"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
