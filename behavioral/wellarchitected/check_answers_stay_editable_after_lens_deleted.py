"""answers-stay-editable-after-lens-deleted."""
from __future__ import annotations

import json
import time
import uuid

from behavioral_harness import tags

CHECK = "answers-stay-editable-after-lens-deleted"
GROUP = "custom-lens"
SERVICES = ["wellarchitected"]

_QUESTION = "gatequestion"
_SAFE = "gate_safe"
_RISKY = "gate_risky"


def _lens_document(name):
    """One question: the safe choice carries no risk, anything else is high risk."""
    def choice(cid, title):
        return {
            "id": cid, "title": title,
            "helpfulResource": {"displayText": "Why this matters"},
            "improvementPlan": {"displayText": "How to improve"},
        }

    return json.dumps({
        "schemaVersion": "2021-11-01",
        "name": name,
        "description": "Lens whose owner deletes it while a workload still reviews it",
        "pillars": [{
            "id": "gatepillar", "name": "Release gates",
            "questions": [{
                "id": _QUESTION,
                "title": "Is every release gated?",
                "description": "Releases pass an automated gate before production.",
                "choices": [choice(_SAFE, "Gated releases"), choice(_RISKY, "Manual releases")],
                "riskRules": [
                    {"condition": _SAFE, "risk": "NO_RISK"},
                    {"condition": "default", "risk": "HIGH_RISK"},
                ],
            }],
        }],
    })


def _owned_lens_arns(wa, name):
    arns, token = [], None
    while True:
        kw = {"LensType": "CUSTOM_SELF", "LensName": name, **({"NextToken": token} if token else {})}
        page = wa.list_lenses(**kw)
        arns.extend(s["LensArn"] for s in page["LensSummaries"] if s.get("LensName") == name)
        token = page.get("NextToken")
        if not token:
            return arns


def _lens_status(wa, wid, arn, want, budget_s=120.0):
    """Poll the workload's review of ``arn`` until its LensStatus is ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = wa.get_lens_review(WorkloadId=wid, LensAlias=arn)["LensReview"]["LensStatus"]
        if status == want:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"the lens review stayed {status!r}, never {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """After its owner deletes a custom lens, a workload's review of it reads DELETED, yet its
    answers stay editable and the deleted version's risk rules still derive each answer's risk.
    """
    wa = ctx.client("wellarchitected")
    name = ctx.unique_name("sim2real-behav-lens-del-")
    arn = wa.import_lens(
        JSONString=_lens_document(name), ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )["LensArn"]

    def _delete_lens_if_present():
        # A lens already deleted by the check is no longer listed; delete only what remains.
        for remaining in _owned_lens_arns(wa, name):
            wa.delete_lens(
                LensAlias=remaining, LensStatus="ALL", ClientRequestToken=str(uuid.uuid4()),
            )

    ctx.on_cleanup(_delete_lens_if_present)
    wa.create_lens_version(
        LensAlias=arn, LensVersion="1.0", IsMajorVersion=True,
        ClientRequestToken=str(uuid.uuid4()),
    )
    wid = wa.create_workload(
        WorkloadName=ctx.unique_name("sim2real-behav-wa-lensdel-"),
        Description="workload reviewing a lens its owner deletes",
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

    safe = wa.update_answer(
        WorkloadId=wid, LensAlias=arn, QuestionId=_QUESTION, SelectedChoices=[_SAFE],
    )["Answer"]
    assert safe["Risk"] == "NONE", f"the safe choice was rated {safe['Risk']!r}, expected 'NONE'"

    before = _owned_lens_arns(wa, name)
    assert before == [arn], f"before deletion the owned lenses named {name!r} are {before!r}"
    wa.delete_lens(LensAlias=arn, LensStatus="PUBLISHED", ClientRequestToken=str(uuid.uuid4()))
    _lens_status(wa, wid, arn, "DELETED")
    listed = _owned_lens_arns(wa, name)
    assert arn not in listed, f"the deleted lens is still listed among owned lenses: {listed!r}"

    # Re-answer both ways so each of the deleted version's rules must still apply.
    resafe = wa.update_answer(
        WorkloadId=wid, LensAlias=arn, QuestionId=_QUESTION, SelectedChoices=[_SAFE],
    )["Answer"]
    assert resafe["Risk"] == "NONE", (
        f"after the lens was deleted the safe choice was rated {resafe['Risk']!r}, expected 'NONE'"
    )
    risky = wa.update_answer(
        WorkloadId=wid, LensAlias=arn, QuestionId=_QUESTION, SelectedChoices=[_RISKY],
        Notes="changed after the lens was deleted",
    )["Answer"]
    assert risky["Risk"] == "HIGH", (
        f"after the lens was deleted the risky choice was rated {risky['Risk']!r}, expected 'HIGH'"
    )

    read = wa.get_answer(WorkloadId=wid, LensAlias=arn, QuestionId=_QUESTION)["Answer"]
    got = (read["SelectedChoices"], read["Risk"], read.get("Notes"))
    want = ([_RISKY], "HIGH", "changed after the lens was deleted")
    assert got == want, f"GetAnswer on the deleted lens's review reads {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
