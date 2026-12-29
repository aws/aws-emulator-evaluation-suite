"""infer-rxnorm-unpaired-surrogate-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "infer-rxnorm-unpaired-surrogate-rejected"
GROUP = "validation"
SERVICES = ["comprehendmedical"]

_DRUG = "lisinopril"
_TAIL = f"The patient was started on {_DRUG} 10 mg once a day for hypertension."
_EMOJI = "\U0001f48a"
_ENCODING_REFUSAL = ("InvalidEncodingException", "Please provide a valid utf-8 encoded text.")


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the text was expected to be refused, but InferRxNorm answered {answer!r}")


def _drug(answer):
    """The one medication entity naming the drug: its offsets and its highest-scoring RxNorm code."""
    found = [e for e in answer["Entities"] if e["Text"].lower() == _DRUG]
    assert len(found) == 1, (
        f"expected one {_DRUG!r} entity, got texts {[e['Text'] for e in answer['Entities']]!r}"
    )
    concepts = found[0].get("RxNormConcepts", [])
    assert concepts, f"the {_DRUG!r} entity carried no RxNorm concept: {found[0]!r}"
    best = max(concepts, key=lambda c: c["Score"])["Code"]
    return found[0]["BeginOffset"], found[0]["EndOffset"], best


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """InferRxNorm refuses text holding an unpaired UTF-16 surrogate, high or low half, with
    InvalidEncodingException, while the same note with a whole astral character before the drug
    is linked to the same top RxNorm concept, its offsets moved by the prefix's UTF-16 length.
    """
    cm = ctx.client("comprehendmedical")

    plain_begin, plain_end, plain_codes = _drug(cm.infer_rx_norm(Text=_TAIL))
    assert _TAIL[plain_begin:plain_end].lower() == _DRUG, (
        f"offsets {plain_begin}..{plain_end} cover {_TAIL[plain_begin:plain_end]!r}, not {_DRUG!r}"
    )

    prefix = f"Note {_EMOJI} "
    shift = len(prefix.encode("utf-16-le")) // 2
    begin, end, codes = _drug(cm.infer_rx_norm(Text=prefix + _TAIL))
    assert (begin, end) == (plain_begin + shift, plain_end + shift), (
        f"with a {shift}-unit prefix the drug sat at {begin}..{end}, "
        f"expected {plain_begin + shift}..{plain_end + shift}"
    )
    assert codes == plain_codes, (
        f"the prefixed note's top concept was {codes!r}, the plain note's {plain_codes!r}"
    )

    above_bmp = ord(_EMOJI) - 0x10000
    high, low = chr(0xD800 + (above_bmp >> 10)), chr(0xDC00 + (above_bmp & 0x3FF))
    for half in (high, low):
        got = _refused(lambda h=half: cm.infer_rx_norm(Text=f"Note {h} " + _TAIL))
        assert got == _ENCODING_REFUSAL, (
            f"a lone surrogate U+{ord(half):04X} was refused with {got!r}, "
            f"expected {_ENCODING_REFUSAL!r}"
        )

    again = _drug(cm.infer_rx_norm(Text=_TAIL))
    assert again == (plain_begin, plain_end, plain_codes), (
        f"after the refusals the plain note answered {again!r}, "
        f"first {(plain_begin, plain_end, plain_codes)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
