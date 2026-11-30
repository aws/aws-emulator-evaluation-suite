"""infer-icd10cm-offsets-count-utf16-units-past-astral-text."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "infer-icd10cm-offsets-count-utf16-units-past-astral-text"
GROUP = "invariant"
SERVICES = ["comprehendmedical"]

# Accented letters and an em dash are one UTF-16 unit but several UTF-8 bytes; the clipboard
# symbol lies outside the Basic Multilingual Plane, so it is one code point and two UTF-16 units.
_NOTE = (
    "Señora Pérez \U0001f4cb — intake summary: she was diagnosed with pneumonia last week "
    "and also has chronic kidney disease."
)
_UNITS = _NOTE.encode("utf-16-le")


def _units_before(fragment: str) -> int:
    """UTF-16 code units in the note ahead of the first occurrence of ``fragment``."""
    return len(_NOTE[: _NOTE.index(fragment)].encode("utf-16-le")) // 2


def _assert_slice(label: str, span: dict) -> None:
    begin, end = span["BeginOffset"], span["EndOffset"]
    cut = _UNITS[2 * begin : 2 * end].decode("utf-16-le")
    assert cut == span["Text"], f"{label} Text {span['Text']!r} but UTF-16 units [{begin}:{end}] hold {cut!r}"


@tags("axis:happy-path", "cap:unclassified", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """InferICD10CM counts BeginOffset/EndOffset in UTF-16 code units, so a character outside the
    BMP ahead of an entity counts as two, and every span slices back to its own Text."""
    cm = ctx.client("comprehendmedical")
    entities = cm.infer_icd10_cm(Text=_NOTE)["Entities"]

    found = {e["Text"].lower(): e for e in entities}
    assert "pneumonia" in found, f"no pneumonia entity among {sorted(found)!r}"
    pneumonia = found["pneumonia"]
    assert pneumonia["Category"] == "MEDICAL_CONDITION", f"pneumonia has category {pneumonia['Category']!r}"
    begin = _units_before("pneumonia")
    span = (pneumonia["BeginOffset"], pneumonia["EndOffset"])
    assert span == (begin, begin + len("pneumonia")), (
        f"pneumonia spans {span[0]}..{span[1]}, expected UTF-16 units {begin}..{begin + len('pneumonia')}"
    )
    codes = [c["Code"] for c in pneumonia["ICD10CMConcepts"]]
    assert any(code.startswith("J18") for code in codes), f"pneumonia linked to {codes!r}, none in J18"

    for entity in entities:
        _assert_slice("entity", entity)
        for attribute in entity.get("Attributes", []):
            _assert_slice("attribute", attribute)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
