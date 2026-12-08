"""export-lens-serves-each-published-version-and-the-draft."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-lens-serves-each-published-version-and-the-draft"
GROUP = "custom-lens-export"
SERVICES = ["wellarchitected"]

_PILLAR = "release_ops"
_QUESTION = "release_runbook"
_TITLE_FIRST = "Is the release runbook written down?"
_TITLE_SECOND = "Is the release runbook rehearsed each quarter?"


def _lens_document(name: str, question_title: str) -> str:
    """A one-pillar, one-question custom lens whose question title marks its revision."""
    return json.dumps({
        "schemaVersion": "2021-11-01",
        "name": name,
        "description": "Release readiness questions.",
        "pillars": [{
            "id": _PILLAR,
            "name": "Release operations",
            "questions": [{
                "id": _QUESTION,
                "title": question_title,
                "description": "Releases follow a documented, practised procedure.",
                "choices": [
                    {"id": "runbook_yes", "title": "Yes",
                     "helpfulResource": {"displayText": "A runbook exists."},
                     "improvementPlan": {"displayText": "Write the runbook."}},
                    {"id": "runbook_no", "title": "None of these",
                     "helpfulResource": {"displayText": "No runbook exists."}},
                ],
                "riskRules": [
                    {"condition": "runbook_yes", "risk": "NO_RISK"},
                    {"condition": "default", "risk": "HIGH_RISK"},
                ],
            }],
        }],
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _exported(wa, lens_arn: str, version: str | None = None) -> dict:
    """ExportLens parsed as JSON, for one version or, with none, the lens's default."""
    kwargs = {"LensAlias": lens_arn}
    if version is not None:
        kwargs["LensVersion"] = version
    out = wa.export_lens(**kwargs)
    return json.loads(out["LensJSON"])


def _question_title(doc: dict) -> str:
    pillars = doc["pillars"]
    assert [p["id"] for p in pillars] == [_PILLAR], f"exported pillars {pillars!r}"
    questions = pillars[0]["questions"]
    assert [q["id"] for q in questions] == [_QUESTION], f"exported questions {questions!r}"
    return questions[0]["title"]


def _draft_title(wa, lens_arn: str, want: str, budget_s: float) -> str:
    """Poll the default export until it carries ``want``; a re-import may land asynchronously."""
    deadline = time.monotonic() + budget_s
    while True:
        title = _question_title(_exported(wa, lens_arn))
        if title == want:
            return title
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after re-importing, the versionless export still reads title {title!r} "
                f"after {budget_s:.0f}s, expected the new draft {want!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ExportLens returns the JSON of the named published version, which a later draft or version
    never rewrites, and with no version it returns the latest draft the owner imported.

    Reference: https://docs.aws.amazon.com/wellarchitected/latest/APIReference/API_ExportLens.html
    Reference: https://docs.aws.amazon.com/wellarchitected/latest/userguide/lenses-format-specification.html
    """
    wa = ctx.client("wellarchitected")
    name = ctx.unique_name("sim2real-behav-wa-export-")

    imported = wa.import_lens(
        JSONString=_lens_document(name, _TITLE_FIRST),
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )
    lens_arn = imported["LensArn"]
    ctx.on_cleanup(_teardown(
        lambda arn=lens_arn: wa.delete_lens(
            LensAlias=arn, LensStatus="ALL", ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    pattern = rf"arn:aws[a-z-]*:wellarchitected:{re.escape(ctx.region)}:{ctx.account}:lens/[0-9a-f]{{32}}"
    assert re.fullmatch(pattern, lens_arn), f"ImportLens returned a lens ARN of unexpected shape {lens_arn!r}"

    first = _exported(wa, lens_arn)
    assert first["name"] == name, f"the draft export names {first['name']!r}, expected the imported name"
    assert first["schemaVersion"] == "2021-11-01", f"schemaVersion {first['schemaVersion']!r}"
    assert _question_title(first) == _TITLE_FIRST, f"draft export title {_question_title(first)!r}"

    published = wa.create_lens_version(
        LensAlias=lens_arn, LensVersion="1.0", IsMajorVersion=True,
        ClientRequestToken=str(uuid.uuid4()),
    )
    assert published["LensVersion"] == "1.0", f"CreateLensVersion returned {published['LensVersion']!r}"
    assert published["LensArn"] == lens_arn, "CreateLensVersion returned another lens ARN"

    wa.import_lens(
        LensAlias=lens_arn,
        JSONString=_lens_document(name, _TITLE_SECOND),
        ClientRequestToken=str(uuid.uuid4()),
    )
    _draft_title(wa, lens_arn, _TITLE_SECOND, max(10.0, min(60.0, ctx.time_left() - 60)))

    v1 = _question_title(_exported(wa, lens_arn, "1.0"))
    assert v1 == _TITLE_FIRST, (
        f"version 1.0 exports title {v1!r} after a new draft, expected its published {_TITLE_FIRST!r}"
    )

    wa.create_lens_version(
        LensAlias=lens_arn, LensVersion="2.0", IsMajorVersion=True,
        ClientRequestToken=str(uuid.uuid4()),
    )
    v2 = _question_title(_exported(wa, lens_arn, "2.0"))
    assert v2 == _TITLE_SECOND, f"version 2.0 exports title {v2!r}, expected {_TITLE_SECOND!r}"
    v1_again = _question_title(_exported(wa, lens_arn, "1.0"))
    assert v1_again == _TITLE_FIRST, (
        f"version 1.0 exports title {v1_again!r} once 2.0 exists, expected {_TITLE_FIRST!r}"
    )

    current = wa.get_lens(LensAlias=lens_arn)["Lens"]
    assert current["LensVersion"] == "2.0", (
        f"GetLens reports version {current['LensVersion']!r}, expected the latest published 2.0"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
