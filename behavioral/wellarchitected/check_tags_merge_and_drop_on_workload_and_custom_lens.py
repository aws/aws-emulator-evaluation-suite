"""tags-merge-and-drop-on-workload-and-custom-lens."""
from __future__ import annotations

import json
import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tags-merge-and-drop-on-workload-and-custom-lens"
GROUP = "tagging"
SERVICES = ["wellarchitected"]


def _lens_document(name: str) -> str:
    """A minimal custom lens with one pillar and one question."""
    return json.dumps({
        "schemaVersion": "2021-11-01",
        "name": name,
        "description": "Cost allocation questions.",
        "pillars": [{
            "id": "cost_alloc",
            "name": "Cost allocation",
            "questions": [{
                "id": "cost_tagged",
                "title": "Are resources tagged by owner?",
                "description": "Every resource names the team that pays for it.",
                "choices": [
                    {"id": "owner_yes", "title": "Yes",
                     "helpfulResource": {"displayText": "Owner tags exist."},
                     "improvementPlan": {"displayText": "Add owner tags."}},
                    {"id": "owner_no", "title": "None of these",
                     "helpfulResource": {"displayText": "No owner tags exist."}},
                ],
                "riskRules": [
                    {"condition": "owner_yes", "risk": "NO_RISK"},
                    {"condition": "default", "risk": "MEDIUM_RISK"},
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


def _merge_then_drop(wa, arn: str, created_with: dict, label: str) -> None:
    """TagResource overwrites one key and adds two; UntagResource drops one and keeps the rest."""
    listed = wa.list_tags_for_resource(WorkloadArn=arn)["Tags"]
    assert listed == created_with, f"{label}: tags at create read {listed!r}, expected {created_with!r}"

    wa.tag_resource(WorkloadArn=arn, Tags={"team": "payments", "tier": "gold", "stage": "beta"})
    merged = dict(created_with, team="payments", tier="gold", stage="beta")
    listed = wa.list_tags_for_resource(WorkloadArn=arn)["Tags"]
    assert listed == merged, f"{label}: after TagResource tags read {listed!r}, expected {merged!r}"

    wa.untag_resource(WorkloadArn=arn, TagKeys=["tier", "stage"])
    kept = dict(created_with, team="payments")
    listed = wa.list_tags_for_resource(WorkloadArn=arn)["Tags"]
    assert listed == kept, f"{label}: after UntagResource tags read {listed!r}, expected {kept!r}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource merges tags into a workload's and a custom lens's tags, overwriting a key it
    repeats; UntagResource removes only the named keys, and GetWorkload and GetLens agree.

    Reference: https://docs.aws.amazon.com/wellarchitected/latest/APIReference/API_TagResource.html
    Reference: https://docs.aws.amazon.com/wellarchitected/latest/APIReference/API_UntagResource.html
    """
    wa = ctx.client("wellarchitected")
    base = {"sim2real": CHECK, "team": "storefront"}

    created = wa.create_workload(
        WorkloadName=ctx.unique_name("sim2real-behav-wa-tags-"),
        Description="Storefront workload.",
        Environment="PREPRODUCTION",
        ReviewOwner="review-owner@example.com",
        Lenses=["wellarchitected"],
        AwsRegions=[ctx.region],
        ClientRequestToken=str(uuid.uuid4()),
        Tags=base,
    )
    wid, workload_arn = created["WorkloadId"], created["WorkloadArn"]
    ctx.on_cleanup(_teardown(
        lambda w=wid: wa.delete_workload(WorkloadId=w, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    pattern = rf"arn:aws[a-z-]*:wellarchitected:{re.escape(ctx.region)}:{ctx.account}:workload/{wid}"
    assert re.fullmatch(pattern, workload_arn), (
        f"CreateWorkload returned a workload ARN of unexpected shape {workload_arn!r}"
    )

    lens_name = ctx.unique_name("sim2real-behav-wa-tagslens-")
    lens_arn = wa.import_lens(
        JSONString=_lens_document(lens_name), ClientRequestToken=str(uuid.uuid4()), Tags=base,
    )["LensArn"]
    ctx.on_cleanup(_teardown(
        lambda arn=lens_arn: wa.delete_lens(
            LensAlias=arn, LensStatus="ALL", ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    wa.create_lens_version(
        LensAlias=lens_arn, LensVersion="1.0", IsMajorVersion=True,
        ClientRequestToken=str(uuid.uuid4()),
    )

    _merge_then_drop(wa, workload_arn, base, "workload")
    _merge_then_drop(wa, lens_arn, base, "custom lens")

    want = dict(base, team="payments")
    workload_tags = wa.get_workload(WorkloadId=wid)["Workload"]["Tags"]
    assert workload_tags == want, f"GetWorkload reads tags {workload_tags!r}, expected {want!r}"
    lens_tags = wa.get_lens(LensAlias=lens_arn)["Lens"]["Tags"]
    assert lens_tags == want, f"GetLens reads tags {lens_tags!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
