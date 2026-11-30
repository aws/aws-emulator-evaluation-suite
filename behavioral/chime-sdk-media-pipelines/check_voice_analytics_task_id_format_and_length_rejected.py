"""voice-analytics-task-id-format-and-length-rejected."""
from __future__ import annotations

import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "voice-analytics-task-id-format-and-length-rejected"
GROUP = "negative-classes"
SERVICES = ["chime-sdk-media-pipelines"]

_PATTERN = "[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}"
_NOT_HEX = "q" * 8 + "-qqqq-qqqq-qqqq-" + "q" * 12
_SHORT = "abcdef01-2345-6789-abcd-ef012345678"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refused call; an accepted one fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message") or ""
    raise AssertionError(f"the call was expected to be refused, it returned {result!r}")


def _pattern_clause(value: str, member: str) -> str:
    return (f"Value '{value}' at '{member}' failed to satisfy constraint: Member must satisfy regular "
            f"expression pattern: {_PATTERN}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Voice tone analysis and speaker search task calls refuse a task id that is not a 36-character
    hexadecimal GUID with ValidationException naming the member and every constraint it fails, before
    any pipeline lookup; two failed constraints are both named, in either order."""
    raw = ctx.client("chime-sdk-media-pipelines", config=Config(parameter_validation=False))
    pipeline = str(uuid.uuid4())

    for call, member in (
        (lambda: raw.stop_voice_tone_analysis_task(Identifier=pipeline, VoiceToneAnalysisTaskId=_NOT_HEX),
         "voiceToneAnalysisTaskId"),
        (lambda: raw.stop_speaker_search_task(Identifier=pipeline, SpeakerSearchTaskId=_NOT_HEX),
         "speakerSearchTaskId"),
        (lambda: raw.get_voice_tone_analysis_task(Identifier=pipeline, VoiceToneAnalysisTaskId=_NOT_HEX),
         "voiceToneAnalysisTaskId"),
    ):
        got = _refusal(call)
        want = ("ValidationException", "1 validation error detected: " + _pattern_clause(_NOT_HEX, member))
        assert got == want, f"a non-hexadecimal {member} answered {got!r}"

    code, message = _refusal(
        lambda: raw.stop_voice_tone_analysis_task(Identifier=pipeline, VoiceToneAnalysisTaskId=_SHORT))
    assert code == "ValidationException", f"a 35-character task id answered {code!r}: {message!r}"
    head = "2 validation errors detected: "
    assert message.startswith(head), f"a 35-character task id answered {message!r}"
    # AWS does not fix the order of the two failed constraints.
    clauses = set(message[len(head):].split("; "))
    assert clauses == {
        _pattern_clause(_SHORT, "voiceToneAnalysisTaskId"),
        f"Value '{_SHORT}' at 'voiceToneAnalysisTaskId' failed to satisfy constraint: Member must have "
        "length greater than or equal to 36",
    }, f"a 35-character task id answered {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
