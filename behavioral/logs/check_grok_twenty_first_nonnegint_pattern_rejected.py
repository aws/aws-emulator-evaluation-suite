"""grok-twenty-first-nonnegint-pattern-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-twenty-first-nonnegint-pattern-rejected"
GROUP = "transformers"
SERVICES = ["logs"]

_MAX_PATTERNS = 20


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _counters(count: int) -> list:
    """One grok processor of ``count`` comma-separated NONNEGINT captures, c1..cN."""
    match = ",".join("%{NONNEGINT:c" + str(n) + "}" for n in range(1, count + 1))
    return [{"grok": {"match": match}}]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A grok match holds at most 20 patterns: twenty NONNEGINT install and keep leading zeros, a
    twenty-first is refused and the installed transformer stays as it was.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-nonneg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )

    at_limit = _counters(_MAX_PATTERNS)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=at_limit)
    installed = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert installed == at_limit, f"GetTransformer returned {installed!r}, expected {at_limit!r}"

    # Zero and zero-padded values are whole numbers NONNEGINT keeps verbatim.
    values = [str(n).zfill(3) if n % 2 else str(n) for n in range(_MAX_PATTERNS)]
    dry = logs.test_transformer(transformerConfig=at_limit, logEventMessages=[",".join(values)])
    fields = json.loads(dry["transformedLogs"][0]["transformedEventMessage"])
    want = {f"c{n}": v for n, v in enumerate(values, start=1)}
    assert fields == want, f"twenty NONNEGINT captures should be {want!r}; got {fields!r}"

    over = _counters(_MAX_PATTERNS + 1)
    expected = (
        "InvalidParameterException",
        f"Grok parser supports a maximum of {_MAX_PATTERNS} patterns",
    )
    put = _refusal(lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=over))
    assert put == expected, f"PutTransformer with 21 patterns gave {put!r}, expected {expected!r}"

    after = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert after == at_limit, (
        f"a refused PutTransformer must leave the installed config as it was: {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
