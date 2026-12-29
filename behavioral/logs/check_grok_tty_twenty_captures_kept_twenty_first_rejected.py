"""grok-tty-twenty-captures-kept-twenty-first-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-tty-twenty-captures-kept-twenty-first-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

TTY_LIMIT = 20


def _terminals(count: int) -> list[str]:
    """``count`` terminal device paths, alternating pseudo-terminals and tty devices."""
    return [f"/dev/pts/{n}" if n % 2 else f"/dev/tty{n}" for n in range(1, count + 1)]


def _tty_grok(count: int) -> list[dict]:
    """One grok processor of ``count`` TTY captures t1..tN, separated by single spaces."""
    return [{"grok": {"match": " ".join(f"%{{TTY:t{n}}}" for n in range(1, count + 1))}}]


def _code_and_message(call) -> tuple[str, str]:
    """What ``call`` is refused with, as ``(code, message)``; success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused; it returned {out!r}")


def _poll_config(logs, group: str, want: list[dict]) -> list[dict]:
    """``group``'s stored transformer, re-read a bounded number of times until it is ``want``."""
    latest = None
    for attempt in range(8):
        latest = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
        if latest == want:
            break
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    return latest


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A grok match holds at most 20 patterns in total: twenty TTY captures are stored and capture
    pts and tty device paths, and a twenty-first pattern, TTY or WORD, is refused with the same
    InvalidParameterException, the stored twenty untouched.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-tty-grok-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _purge() -> None:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_purge)

    accepted = _tty_grok(TTY_LIMIT)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=accepted)
    on_record = _poll_config(logs, group, accepted)
    assert on_record == accepted, f"twenty TTY captures were stored as {on_record!r}"

    paths = _terminals(TTY_LIMIT)
    run_out = logs.test_transformer(transformerConfig=accepted,
                                    logEventMessages=[" ".join(paths)])
    record = json.loads(run_out["transformedLogs"][0]["transformedEventMessage"])
    target = {f"t{n + 1}": p for n, p in enumerate(paths)}
    actual = {k: record.get(k) for k in target}
    assert actual == target, f"twenty TTY captures parsed {actual!r}, expected {target!r}"

    too_many = _tty_grok(TTY_LIMIT + 1)
    refusal = ("InvalidParameterException",
               f"Grok parser supports a maximum of {TTY_LIMIT} patterns")
    seen = _code_and_message(lambda: logs.put_transformer(logGroupIdentifier=group,
                                                          transformerConfig=too_many))
    assert seen == refusal, f"PutTransformer with 21 TTY captures answered {seen!r}"

    current = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
    assert current == accepted, f"the refused update left GetTransformer at {current!r}"

    seen = _code_and_message(lambda: logs.test_transformer(
        transformerConfig=too_many, logEventMessages=[" ".join(_terminals(TTY_LIMIT + 1))]))
    assert seen == refusal, f"TestTransformer with 21 TTY captures answered {seen!r}"

    mixed = [{"grok": {"match": accepted[0]["grok"]["match"] + " %{WORD:w}"}}]
    seen = _code_and_message(lambda: logs.test_transformer(
        transformerConfig=mixed, logEventMessages=[" ".join(paths) + " tail"]))
    assert seen == refusal, f"TestTransformer with 20 TTY and one WORD capture answered {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
