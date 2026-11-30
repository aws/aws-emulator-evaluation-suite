"""put-transformer-sixth-datetime-match-pattern-rejected-and-five-kept."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-transformer-sixth-datetime-match-pattern-rejected-and-five-kept"
GROUP = "transformers"
SERVICES = ["logs"]

_FIVE = ["yyyy-MM-dd", "dd.MM.yyyy", "yyyyMMdd", "MM/dd/yyyy", "yyyy/MM/dd"]
_SIX = _FIVE + ["dd-MM-yyyy"]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _chain(patterns):
    return [
        {"parseJSON": {}},
        {"dateTimeConverter": {"source": "day", "target": "iso", "matchPatterns": patterns}},
    ]


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an accepted call is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted: {result!r}")


def _stored_patterns(logs, group):
    cfg = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig", [])
    return cfg[1]["dateTimeConverter"]["matchPatterns"] if len(cfg) == 2 else None


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutTransformer refuses a dateTimeConverter with six match patterns, one over its maximum of
    five, and the five-pattern converter already stored on the log group stays as it was.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DateTimeConverter.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-logs-dtc6p-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": "dtc6p"})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))

    logs.put_transformer(logGroupIdentifier=group, transformerConfig=_chain(_FIVE))
    ctx.on_cleanup(_teardown(lambda: logs.delete_transformer(logGroupIdentifier=group),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + max(20.0, _time_left(ctx) - 60.0)
    before = _stored_patterns(logs, group)
    while before is None and time.monotonic() < deadline:
        time.sleep(2.0)
        before = _stored_patterns(logs, group)
    assert before == _FIVE, f"the five-pattern converter was stored as {before!r}"

    got = _refusal(lambda: logs.put_transformer(logGroupIdentifier=group,
                                                transformerConfig=_chain(_SIX)))
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'transformerConfig.2.member.dateTimeConverter."
        "matchPatterns' failed to satisfy constraint: Member must have length less than or equal to 5",
    ), f"six match patterns answered {got!r}"

    after = _stored_patterns(logs, group)
    assert after == _FIVE, f"after the refusal the stored patterns are {after!r}"

    # The same six patterns are refused by the dry-run surface as well.
    dry = _refusal(lambda: logs.test_transformer(transformerConfig=_chain(_SIX),
                                                 logEventMessages=['{"day": "2022-07-04"}']))
    assert dry == got, (
        f"TestTransformer with six patterns answered {dry!r}, PutTransformer {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
