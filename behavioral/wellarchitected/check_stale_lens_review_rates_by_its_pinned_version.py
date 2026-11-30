"""stale-lens-review-rates-by-its-pinned-version."""
from __future__ import annotations

import json
import time
import uuid

from behavioral_harness import tags

CHECK = "stale-lens-review-rates-by-its-pinned-version"
GROUP = "custom-lens"
SERVICES = ["wellarchitected"]

_QUESTION = "backupquestion"
_TESTED = "backup_tested"
_UNTESTED = "backup_untested"


def _document(name, no_risk_choice):
    """One question whose only risk-free answer is ``no_risk_choice``."""
    def choice(cid, title):
        return {
            "id": cid, "title": title,
            "helpfulResource": {"displayText": "Background"},
            "improvementPlan": {"displayText": "Next step"},
        }

    return json.dumps({
        "schemaVersion": "2021-11-01",
        "name": name,
        "description": "Lens whose risk rules change between major versions",
        "pillars": [{
            "id": "backuppillar", "name": "Recovery",
            "questions": [{
                "id": _QUESTION,
                "title": "How are backups verified?",
                "description": "Restores are exercised on a schedule.",
                "choices": [choice(_TESTED, "Restores tested"), choice(_UNTESTED, "Never restored")],
                "riskRules": [
                    {"condition": no_risk_choice, "risk": "NO_RISK"},
                    {"condition": "default", "risk": "HIGH_RISK"},
                ],
            }],
        }],
    })


def _review_until(wa, wid, arn, holds, what, budget_s=120.0):
    """Poll GetLensReview until ``holds(review)``; status and risk counts settle asynchronously."""
    deadline = time.monotonic() + budget_s
    while True:
        review = wa.get_lens_review(WorkloadId=wid, LensAlias=arn)["LensReview"]
        if holds(review):
            return review
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last review read {review!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A review left on lens version 1.0 after 2.0 is published stays editable, and each edit is
    rated by 1.0's risk rules, not by the newer version's inverted ones.
    """
    wa = ctx.client("wellarchitected")
    name = ctx.unique_name("sim2real-behav-lens-pin-")
    arn = wa.import_lens(
        JSONString=_document(name, _TESTED), ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )["LensArn"]
    ctx.on_cleanup(
        lambda: wa.delete_lens(
            LensAlias=arn, LensStatus="ALL", ClientRequestToken=str(uuid.uuid4()),
        )
    )
    wa.create_lens_version(
        LensAlias=arn, LensVersion="1.0", IsMajorVersion=True,
        ClientRequestToken=str(uuid.uuid4()),
    )
    wid = wa.create_workload(
        WorkloadName=ctx.unique_name("sim2real-behav-wa-pin-"),
        Description="workload left on an older lens version",
        Environment="PREPRODUCTION",
        ReviewOwner="owner@example.com",
        Lenses=["wellarchitected", arn],
        AwsRegions=[ctx.region],
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )["WorkloadId"]
    ctx.on_cleanup(
        lambda: wa.delete_workload(WorkloadId=wid, ClientRequestToken=str(uuid.uuid4()))
    )

    first = wa.update_answer(
        WorkloadId=wid, LensAlias=arn, QuestionId=_QUESTION, SelectedChoices=[_UNTESTED],
    )["Answer"]
    assert first["Risk"] == "HIGH", f"1.0 rated the untested choice {first['Risk']!r}, expected 'HIGH'"

    # Version 2.0 inverts the rule: only the untested choice is risk-free.
    wa.import_lens(
        LensAlias=arn, JSONString=_document(name, _UNTESTED), ClientRequestToken=str(uuid.uuid4()),
    )
    wa.create_lens_version(
        LensAlias=arn, LensVersion="2.0", IsMajorVersion=True,
        ClientRequestToken=str(uuid.uuid4()),
    )
    _review_until(
        wa, wid, arn, lambda r: r["LensStatus"] == "NOT_CURRENT",
        "publishing 2.0 never marked the review NOT_CURRENT",
    )

    edited = wa.update_answer(
        WorkloadId=wid, LensAlias=arn, QuestionId=_QUESTION, SelectedChoices=[_TESTED],
    )["Answer"]
    assert edited["Risk"] == "NONE", (
        f"an edit on the 1.0 review was rated {edited['Risk']!r}; 1.0's rules give 'NONE' "
        f"(2.0's would give 'HIGH')"
    )

    read = wa.get_answer(WorkloadId=wid, LensAlias=arn, QuestionId=_QUESTION)["Answer"]
    got = (read["SelectedChoices"], read["Risk"])
    assert got == ([_TESTED], "NONE"), (
        f"GetAnswer reads {got!r}, expected ([{_TESTED!r}], 'NONE')"
    )
    review = _review_until(
        wa, wid, arn, lambda r: r["RiskCounts"].get("NONE") == 1,
        "the review's risk counts never showed the edited answer as risk-free",
    )
    pinned = (review["LensVersion"], review["LensStatus"], review["RiskCounts"].get("HIGH", 0))
    assert pinned == ("1.0", "NOT_CURRENT", 0), (
        f"after the edit the review reads (version, status, HIGH count) {pinned!r}, "
        f"expected ('1.0', 'NOT_CURRENT', 0)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
