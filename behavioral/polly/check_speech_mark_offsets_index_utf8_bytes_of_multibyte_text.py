"""speech-mark-offsets-index-utf8-bytes-of-multibyte-text."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "speech-mark-offsets-index-utf8-bytes-of-multibyte-text"
GROUP = "speech-marks"
SERVICES = ["polly"]

_TEXT = "Café naïve résumé, then a trip to 東京 tomorrow."


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Word and sentence mark start/end are byte offsets into the UTF-8 input, so the encoded
    text sliced by them decodes to each mark's value even after multibyte characters.

    Reference: https://docs.aws.amazon.com/polly/latest/dg/output.html
    """
    polly = ctx.client("polly")
    raw = _TEXT.encode("utf-8")
    resp = polly.synthesize_speech(
        Text=_TEXT, OutputFormat="json", SpeechMarkTypes=["sentence", "word"],
        VoiceId="Joanna", Engine="standard",
    )
    body = resp["AudioStream"].read().decode("utf-8")
    marks = [json.loads(line) for line in body.splitlines() if line.strip()]
    words = [m for m in marks if m["type"] == "word"]
    sentences = [m for m in marks if m["type"] == "sentence"]
    assert len(sentences) == 1, f"expected one sentence mark, got {sentences!r}"
    assert (sentences[0]["start"], sentences[0]["end"]) == (0, len(raw)), (
        f"sentence mark spans {sentences[0]['start']}:{sentences[0]['end']}, input is {len(raw)} bytes"
    )
    for m in marks:
        sliced = raw[m["start"]:m["end"]].decode("utf-8")
        assert sliced == m["value"], (
            f"bytes {m['start']}:{m['end']} decode to {sliced!r}, mark value is {m['value']!r}"
        )
    values = [m["value"] for m in words]
    for word in ("Café", "naïve", "résumé", "tomorrow"):
        assert word in values, f"no word mark for {word!r}; word marks were {values!r}"
    last = next(m for m in words if m["value"] == "tomorrow")
    char_start = _TEXT.index("tomorrow")
    assert last["start"] == len(_TEXT[:char_start].encode("utf-8")) != char_start, (
        f"'tomorrow' starts at {last['start']}; byte offset is "
        f"{len(_TEXT[:char_start].encode('utf-8'))}, character offset {char_start}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
