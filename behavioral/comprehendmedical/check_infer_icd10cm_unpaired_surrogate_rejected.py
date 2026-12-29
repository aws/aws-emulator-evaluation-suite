"""infer-icd10cm-unpaired-surrogate-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "infer-icd10cm-unpaired-surrogate-rejected"
GROUP = "validation"
SERVICES = ["comprehendmedical"]

_CONDITION = "pneumonia"
_NOTE = f"Chest film today is consistent with {_CONDITION}."
_SYMBOL = "\U0001f321"  # a thermometer, outside the Basic Multilingual Plane


def _code_and_message(call):
    """The error code and message ``call`` is refused with; acceptance raises."""
    try:
        accepted = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"InferICD10CM accepted text it should refuse: {accepted!r}")


def _condition_codes(answer) -> tuple[int, int, str]:
    """Offsets and top-scoring ICD-10-CM code of the single entity whose text is the condition."""
    hits = [e for e in answer["Entities"] if e["Text"].lower() == _CONDITION]
    assert len(hits) == 1, (
        f"wanted one {_CONDITION!r} entity, the answer named {[e['Text'] for e in answer['Entities']]!r}"
    )
    linked = hits[0].get("ICD10CMConcepts", [])
    assert linked, f"the {_CONDITION!r} entity was linked to no ICD-10-CM code: {hits[0]!r}"
    top = sorted(linked, key=lambda c: -c["Score"])[0]["Code"]
    return hits[0]["BeginOffset"], hits[0]["EndOffset"], top


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """InferICD10CM answers InvalidEncodingException for a note ending in an unpaired surrogate,
    either half, while the note ending in the whole astral character keeps the condition's
    offsets and top ICD-10-CM code.
    """
    cm = ctx.client("comprehendmedical")

    baseline = _condition_codes(cm.infer_icd10_cm(Text=_NOTE))
    first, last, _ = baseline
    assert _NOTE[first:last].lower() == _CONDITION, (
        f"offsets {first}..{last} select {_NOTE[first:last]!r} rather than {_CONDITION!r}"
    )

    with_symbol = _condition_codes(cm.infer_icd10_cm(Text=f"{_NOTE} {_SYMBOL}"))
    assert with_symbol == baseline, (
        f"a trailing astral character changed the entity to {with_symbol!r} from {baseline!r}"
    )

    utf16 = _SYMBOL.encode("utf-16-be")
    halves = [chr(int.from_bytes(utf16[:2], "big")), chr(int.from_bytes(utf16[2:], "big"))]
    expected = ("InvalidEncodingException", "Please provide a valid utf-8 encoded text.")
    for half in halves:
        got = _code_and_message(lambda h=half: cm.infer_icd10_cm(Text=f"{_NOTE} {h}"))
        assert got == expected, (
            f"the note ending in U+{ord(half):04X} alone was answered {got!r}, expected {expected!r}"
        )

    after = _condition_codes(cm.infer_icd10_cm(Text=_NOTE))
    assert after == baseline, f"the unchanged note now answers {after!r}, before {baseline!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
