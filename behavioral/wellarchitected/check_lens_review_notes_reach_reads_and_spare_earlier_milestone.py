"""lens-review-notes-reach-reads-and-spare-earlier-milestone."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lens-review-notes-reach-reads-and-spare-earlier-milestone"
GROUP = "lens-review"
SERVICES = ["wellarchitected"]

_LENS = "wellarchitected"
_LENS_NOTE = "Scope is the checkout service only."
_PILLAR = "security"
_PILLAR_NOTE = "Key rotation is owned by the platform group."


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


def _pillar_notes(review: dict) -> dict:
    """Pillar id -> Notes of a lens review, with an absent note read as empty."""
    return {p["PillarId"]: p.get("Notes", "") for p in review["PillarReviewSummaries"]}


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UpdateLensReview stores lens notes and one pillar's notes: its response and GetLensReview
    carry them, other pillars stay blank, ListLensReviews still lists the lens unchanged, and a
    milestone taken earlier keeps none.

    Reference: https://docs.aws.amazon.com/wellarchitected/latest/APIReference/API_UpdateLensReview.html
    """
    wa = ctx.client("wellarchitected")
    name = ctx.unique_name("sim2real-behav-wa-notes-")

    created = wa.create_workload(
        WorkloadName=name,
        Description="Checkout service review.",
        Environment="PREPRODUCTION",
        ReviewOwner="review-owner@example.com",
        Lenses=[_LENS],
        AwsRegions=[ctx.region],
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )
    wid = created["WorkloadId"]
    ctx.on_cleanup(_teardown(
        lambda w=wid: wa.delete_workload(WorkloadId=w, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[0-9a-f]{32}", wid), f"CreateWorkload returned WorkloadId {wid!r}"

    before = wa.get_lens_review(WorkloadId=wid, LensAlias=_LENS)["LensReview"]
    pillars = set(_pillar_notes(before))
    assert _PILLAR in pillars, f"the review lists pillars {sorted(pillars)!r}, without {_PILLAR!r}"
    assert not before.get("Notes"), f"a fresh review already carries lens notes {before.get('Notes')!r}"

    milestone = wa.create_milestone(
        WorkloadId=wid, MilestoneName="before-notes", ClientRequestToken=str(uuid.uuid4())
    )["MilestoneNumber"]
    assert milestone == 1, f"the first milestone was numbered {milestone!r}"

    updated = wa.update_lens_review(
        WorkloadId=wid, LensAlias=_LENS, LensNotes=_LENS_NOTE,
        PillarNotes={_PILLAR: _PILLAR_NOTE},
    )
    assert updated["WorkloadId"] == wid, "UpdateLensReview answered for another workload"
    echoed = updated["LensReview"]
    assert echoed["LensAlias"] == _LENS, f"UpdateLensReview echoed lens {echoed['LensAlias']!r}"
    assert echoed["Notes"] == _LENS_NOTE, f"UpdateLensReview echoed lens notes {echoed['Notes']!r}"
    assert _pillar_notes(echoed)[_PILLAR] == _PILLAR_NOTE, (
        f"UpdateLensReview echoed pillar notes {_pillar_notes(echoed)!r}"
    )

    read = wa.get_lens_review(WorkloadId=wid, LensAlias=_LENS)["LensReview"]
    assert read["Notes"] == _LENS_NOTE, f"GetLensReview reads lens notes {read.get('Notes')!r}"
    notes = _pillar_notes(read)
    assert notes[_PILLAR] == _PILLAR_NOTE, f"GetLensReview reads {_PILLAR} notes {notes[_PILLAR]!r}"
    others = {p: n for p, n in notes.items() if p != _PILLAR and n}
    assert others == {}, f"pillars the update never named gained notes: {others!r}"
    assert set(notes) == pillars, f"the update changed the pillar set to {sorted(notes)!r}"

    summaries = wa.list_lens_reviews(WorkloadId=wid)["LensReviewSummaries"]
    mine = [s for s in summaries if s["LensAlias"] == _LENS]
    assert len(mine) == 1, f"ListLensReviews lists {len(mine)} summaries for {_LENS!r}"
    for field in ("LensArn", "LensVersion", "LensName", "LensStatus"):
        assert read.get(field), f"GetLensReview reads no {field}"
        assert mine[0].get(field) == read.get(field), (
            f"ListLensReviews lists {field} {mine[0].get(field)!r}, GetLensReview reads {read.get(field)!r}"
        )

    frozen = wa.get_lens_review(
        WorkloadId=wid, LensAlias=_LENS, MilestoneNumber=milestone
    )
    assert frozen["MilestoneNumber"] == milestone, f"milestone read returned {frozen.get('MilestoneNumber')!r}"
    frozen_review = frozen["LensReview"]
    assert not frozen_review.get("Notes"), (
        f"the milestone taken before the update reads lens notes {frozen_review.get('Notes')!r}"
    )
    frozen_notes = {p: n for p, n in _pillar_notes(frozen_review).items() if n}
    assert frozen_notes == {}, f"the earlier milestone reads pillar notes {frozen_notes!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
