"""yield-optimization-template-over-length-limit-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'yield-optimization-template-over-length-limit-rejected'
GROUP = 'validation'
SERVICES = ['mediatailor']

_LIMIT = 102400


def _template(length: int) -> str:
    """An OpenRTB bid request template of exactly ``length`` characters, padded in a filler field."""
    doc = {
        "imp": [{"id": "1", "bidfloor": 0.5}],
        "app": {"bundle": "com.example.player", "storeurl": "https://example.com/app"},
        "device": {"ua": "{{player_params.user_agent}}", "ip": "{{player_params.ip}}"},
        "ext": {"pad": ""},
    }
    base = len(json.dumps(doc))
    doc["ext"]["pad"] = "x" * (length - base)
    out = json.dumps(doc)
    assert len(out) == length, f"built a template of {len(out)} characters, wanted {length}"
    return out


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The code and message ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A yield optimization OpenRTB template of exactly 102400 characters is stored whole, and
    one character more is refused with BadRequestException, leaving the stored template unchanged.
    """
    mt = ctx.client("mediatailor")
    name = ctx.unique_name("sim2real-behav-mt-yo-")

    def put(template: str):
        return mt.put_playback_configuration(
            Name=name,
            VideoContentSourceUrl="https://example.com/origin",
            AdDecisionServerUrl="https://example.com/ads",
            YieldOptimizationConfiguration={
                "MinimumUnfilledDuration": 6,
                "PublisherId": "sim2real-publisher",
                "Region": "AMERICAS",
                "OpenRtbTemplate": template,
            },
        )

    at_limit = _template(_LIMIT)
    ctx.on_cleanup(_teardown(lambda: mt.delete_playback_configuration(Name=name), "NotFoundException"))
    put(at_limit)

    stored = mt.get_playback_configuration(Name=name)["YieldOptimizationConfiguration"]
    got = stored["OpenRtbTemplate"]
    assert len(got) == _LIMIT, f"stored template has {len(got)} characters, expected {_LIMIT}"
    assert got == at_limit, "the stored template differs from the one sent at the limit"

    over = _template(_LIMIT + 1)
    code, message = _refusal(lambda: put(over))
    assert code == "BadRequestException", (
        f"a {_LIMIT + 1}-character template gave {code!r}: {message[:200]!r}"
    )
    # The refusal echoes the value cut at the limit, so the expected text is built from it.
    expected = (
        f"OpenRtbTemplate length cannot exceed {_LIMIT}. length: {_LIMIT + 1}, "
        f"valueToMaxLength: {over[:_LIMIT]}"
    )
    assert message == expected, (
        f"refusal message ({len(message)} characters) starts {message[:120]!r}, "
        f"expected {len(expected)} characters starting {expected[:120]!r}"
    )

    after = mt.get_playback_configuration(Name=name)["YieldOptimizationConfiguration"]["OpenRtbTemplate"]
    assert after == at_limit, (
        f"after the refused put the stored template has {len(after)} characters, "
        f"expected the {_LIMIT}-character one unchanged"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
