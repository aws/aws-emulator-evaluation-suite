"""grok-word-twenty-first-pattern-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-word-twenty-first-pattern-rejected"
GROUP = "transformer-grok"
SERVICES = ["logs"]

CAP_MESSAGE = "Grok parser supports a maximum of 20 patterns"


def _words(count: int) -> list[str]:
    """Distinct word-character tokens: letters, digits and underscores only."""
    return [f"tok_{i:02d}x{chr(97 + i % 26)}" for i in range(count)]


def _word_match(count: int) -> str:
    return ",".join(f"%{{WORD:w{i:02d}}}" for i in range(count))


def _rejection(call):
    """The refusal ``call`` raises as (code, message); success is itself a failure."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted although a refusal was expected: {accepted!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """A grok match holds at most 20 patterns: twenty WORD captures parse whole words, and a
    twenty-first pattern, WORD or another name, is refused without replacing the stored transformer.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-word-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _delete(name=group) -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_delete)

    twenty = [{"grok": {"match": _word_match(20)}}]
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=twenty)
    assert logs.get_transformer(logGroupIdentifier=group)["transformerConfig"] == twenty, (
        "the twenty-WORD transformer did not read back as written"
    )

    words = _words(20)
    parsed = logs.test_transformer(transformerConfig=twenty, logEventMessages=[",".join(words)])
    fields = json.loads(parsed["transformedLogs"][0]["transformedEventMessage"])
    expected = {f"w{i:02d}": w for i, w in enumerate(words)}
    assert fields == expected, f"twenty WORD captures gave {fields!r}, expected {expected!r}"

    all_word = [{"grok": {"match": _word_match(21)}}]
    got = _rejection(lambda: logs.put_transformer(logGroupIdentifier=group,
                                                  transformerConfig=all_word))
    assert got == ("InvalidParameterException", CAP_MESSAGE), f"21 WORD patterns gave {got!r}"

    mixed = [{"grok": {"match": _word_match(20) + ",%{NUMBER:tail}"}}]
    got = _rejection(lambda: logs.put_transformer(logGroupIdentifier=group,
                                                  transformerConfig=mixed))
    assert got == ("InvalidParameterException", CAP_MESSAGE), (
        f"20 WORD patterns plus one NUMBER gave {got!r}"
    )

    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored == twenty, f"a refused put replaced the stored transformer with {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
