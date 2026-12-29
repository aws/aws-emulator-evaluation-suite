"""infer-snomedct-unpaired-surrogate-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "infer-snomedct-unpaired-surrogate-rejected"
GROUP = "validation"
SERVICES = ["comprehendmedical"]

_FINDING = "asthma"
_BEFORE = "History of"
_AFTER = f"{_FINDING} since childhood, uses an inhaler as needed."
_GLYPH = "\U0001fac1"  # lungs, encoded in UTF-16 as a surrogate pair


def _rejection(call):
    """Return (Error.Code, Error.Message) of the refused ``call``; raise if it is accepted."""
    try:
        reply = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"InferSNOMEDCT was expected to refuse the text, it returned {reply!r}")


def _finding(reply):
    """(BeginOffset, EndOffset, best SNOMED CT code) of the single entity naming the finding."""
    match = [e for e in reply["Entities"] if e["Text"].lower() == _FINDING]
    assert len(match) == 1, f"expected one {_FINDING!r} entity, got {[e['Text'] for e in reply['Entities']]!r}"
    ranked = sorted(match[0].get("SNOMEDCTConcepts", []), key=lambda c: c["Score"], reverse=True)
    assert ranked, f"the {_FINDING!r} entity listed no SNOMED CT concept: {match[0]!r}"
    return match[0]["BeginOffset"], match[0]["EndOffset"], ranked[0]["Code"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """InferSNOMEDCT refuses a note carrying a lone high or lone low surrogate with
    InvalidEncodingException, while the note carrying the whole pair at that place returns the
    finding with the same best SNOMED CT code, its offsets three UTF-16 units further on.
    """
    cm = ctx.client("comprehendmedical")

    text = f"{_BEFORE} {_AFTER}"
    start, stop, codes = _finding(cm.infer_snomedct(Text=text))
    assert text[start:stop].lower() == _FINDING, (
        f"offsets {start}..{stop} pick {text[start:stop]!r}, not {_FINDING!r}"
    )

    paired = _finding(cm.infer_snomedct(Text=f"{_BEFORE} {_GLYPH} {_AFTER}"))
    want = (start + 3, stop + 3, codes)
    assert paired == want, (
        f"with the pair and a space inserted the finding was {paired!r}, expected {want!r}"
    )

    lead = 0xD800 + ((ord(_GLYPH) - 0x10000) >> 10)
    trail = 0xDC00 + ((ord(_GLYPH) - 0x10000) & 0x3FF)
    refusal = ("InvalidEncodingException", "Please provide a valid utf-8 encoded text.")
    for unit in (trail, lead):
        got = _rejection(lambda u=unit: cm.infer_snomedct(Text=f"{_BEFORE} {chr(u)} {_AFTER}"))
        assert got == refusal, f"a lone U+{unit:04X} was answered {got!r}, expected {refusal!r}"

    restored = _finding(cm.infer_snomedct(Text=text))
    assert restored == (start, stop, codes), (
        f"the original note now answers {restored!r}, at first {(start, stop, codes)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
