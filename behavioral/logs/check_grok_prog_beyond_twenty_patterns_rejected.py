"""grok-prog-beyond-twenty-patterns-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-prog-beyond-twenty-patterns-rejected"
GROUP = "transformers"
SERVICES = ["logs"]

_CAP = 20
_CAP_MESSAGE = f"Grok parser supports a maximum of {_CAP} patterns"


def _program_names(count: int) -> list[str]:
    """Distinct program names drawn from the PROG alphabet: letters, digits, . _ / % -."""
    return [f"app{i}.svc_{i}/worker-{i}%q" for i in range(count)]


def _prog_match(count: int) -> str:
    return " ".join(f"%{{PROG:prog{i:02d}}}" for i in range(count))


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A grok match of twenty PROG patterns captures each program name in place; a twenty-first
    pattern is refused by TestTransformer and PutTransformer, leaving the group without a transformer.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-prog-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )

    names = _program_names(_CAP + 1)
    at_cap = _prog_match(_CAP)

    # Positive control: twenty PROG patterns parse, each capture landing on its own key.
    tested = logs.test_transformer(
        transformerConfig=[{"grok": {"match": at_cap}}],
        logEventMessages=[" ".join(names[:_CAP])],
    )["transformedLogs"]
    assert len(tested) == 1, f"one event was tested but {len(tested)} results came back: {tested!r}"
    parsed = json.loads(tested[0]["transformedEventMessage"])
    expected = {f"prog{i:02d}": names[i] for i in range(_CAP)}
    assert parsed == expected, f"twenty PROG captures should be {expected!r}, got {parsed!r}"

    over_cap = [{"grok": {"match": _prog_match(_CAP + 1)}}]
    got = _refusal(
        lambda: logs.test_transformer(
            transformerConfig=over_cap, logEventMessages=[" ".join(names)]
        )
    )
    assert got == ("InvalidParameterException", _CAP_MESSAGE), (
        f"TestTransformer with {_CAP + 1} PROG patterns: expected "
        f"('InvalidParameterException', {_CAP_MESSAGE!r}), got {got!r}"
    )

    got = _refusal(lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=over_cap))
    assert got == ("InvalidParameterException", _CAP_MESSAGE), (
        f"PutTransformer with {_CAP + 1} PROG patterns: expected "
        f"('InvalidParameterException', {_CAP_MESSAGE!r}), got {got!r}"
    )
    stored = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
    assert stored == [], f"the refused transformer must not be stored, but GetTransformer has {stored!r}"

    logs.put_transformer(logGroupIdentifier=group, transformerConfig=[{"grok": {"match": at_cap}}])
    ctx.on_cleanup(
        _teardown(
            lambda: logs.delete_transformer(logGroupIdentifier=group), "ResourceNotFoundException"
        )
    )
    deadline = time.monotonic() + 60
    while True:
        stored = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
        if stored or time.monotonic() > deadline:
            break
        time.sleep(3)
    assert stored == [{"grok": {"match": at_cap}}], (
        f"GetTransformer should return the twenty-pattern grok processor, got {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
