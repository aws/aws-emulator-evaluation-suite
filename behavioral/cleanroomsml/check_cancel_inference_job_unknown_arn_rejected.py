"""cancel-inference-job-unknown-arn-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-inference-job-unknown-arn-rejected"
GROUP = "inference-jobs"
SERVICES = ["cleanroomsml"]
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cancelling an inference job ARN that names the caller's own membership but no job is
    refused with ResourceNotFoundException naming the job, the membership's job listing stays
    empty, and a membership the caller never joined is refused as an unknown membership instead.

    Reference: https://docs.aws.amazon.com/cleanrooms-ml/latest/APIReference/API_CancelTrainedModelInferenceJob.html
    """
    rooms = ctx.client("cleanrooms")
    crml = ctx.client("cleanroomsml")

    collaboration = rooms.create_collaboration(
        name=ctx.unique_name("sim2real-behav-crml-cancel-"),
        description="single-member collaboration for inference job cancellation",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]
    collaboration_id = collaboration["id"]
    assert UUID.fullmatch(collaboration_id), f"collaboration id {collaboration_id!r} is not a UUID"
    ctx.on_cleanup(_teardown(
        lambda cid=collaboration_id: rooms.delete_collaboration(collaborationIdentifier=cid),
        "ResourceNotFoundException",
    ))
    membership_id = rooms.create_membership(
        collaborationIdentifier=collaboration_id,
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["membership"]["id"]
    assert UUID.fullmatch(membership_id), f"membership id {membership_id!r} is not a UUID"

    listed = crml.list_trained_model_inference_jobs(membershipIdentifier=membership_id)
    assert listed["trainedModelInferenceJobs"] == [], (
        f"a new membership should list no inference jobs, got {listed['trainedModelInferenceJobs']!r}"
    )

    job_arn = (
        f"arn:aws:cleanrooms-ml:{ctx.region}:{ctx.account}:membership/{membership_id}"
        f"/trained-model-inference-job/{uuid.uuid4()}"
    )
    got = _refusal(lambda: crml.cancel_trained_model_inference_job(
        membershipIdentifier=membership_id, trainedModelInferenceJobArn=job_arn
    ))
    assert got == (
        "ResourceNotFoundException",
        f"Trained Model Inference Job: {job_arn} does not exist.",
    ), f"cancelling a job that was never started returned {got!r}"

    got = _refusal(lambda: crml.get_trained_model_inference_job(
        membershipIdentifier=membership_id, trainedModelInferenceJobArn=job_arn
    ))
    assert got == (
        "ResourceNotFoundException",
        f"Trained Model Inference Job: {job_arn} not found in collaboration {membership_id}.",
    ), f"reading the job after the refused cancel returned {got!r}"

    after = crml.list_trained_model_inference_jobs(membershipIdentifier=membership_id)
    assert after["trainedModelInferenceJobs"] == [], (
        f"the refused cancel left jobs in the listing: {after['trainedModelInferenceJobs']!r}"
    )

    # A membership the caller does not hold is refused at the membership, before any job lookup.
    unheld = str(uuid.uuid4())
    unheld_arn = (
        f"arn:aws:cleanrooms-ml:{ctx.region}:{ctx.account}:membership/{unheld}"
        f"/trained-model-inference-job/{uuid.uuid4()}"
    )
    no_membership = ("ResourceNotFoundException", f"Membership: {unheld} not found.")
    got = _refusal(lambda: crml.get_trained_model_inference_job(
        membershipIdentifier=unheld, trainedModelInferenceJobArn=unheld_arn
    ))
    assert got == no_membership, f"reading a job under a membership never joined returned {got!r}"
    got = _refusal(lambda: crml.list_trained_model_inference_jobs(membershipIdentifier=unheld))
    assert got == no_membership, f"listing jobs under a membership never joined returned {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
