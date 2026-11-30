"""cancel-inference-job-foreign-membership-arn-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-inference-job-foreign-membership-arn-rejected"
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


def _own_membership(ctx, rooms, label: str) -> str:
    """Create a single-member collaboration, join it and return the membership id."""
    collaboration_id = rooms.create_collaboration(
        name=ctx.unique_name(f"sim2real-behav-crml-{label}-"),
        description=f"collaboration {label} for membership scoping",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName=label,
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]["id"]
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
    return membership_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An inference job ARN is accepted only under the membership it names: sent under a
    second membership of the same caller it is refused with ValidationException.

    Reference: https://docs.aws.amazon.com/cleanrooms-ml/latest/APIReference/API_CancelTrainedModelInferenceJob.html
    """
    rooms = ctx.client("cleanrooms")
    crml = ctx.client("cleanroomsml")

    first = _own_membership(ctx, rooms, "first")
    second = _own_membership(ctx, rooms, "second")
    job_arn = (
        f"arn:aws:cleanrooms-ml:{ctx.region}:{ctx.account}:membership/{first}"
        f"/trained-model-inference-job/{uuid.uuid4()}"
    )

    # Under the membership the ARN names, the request passes scoping and reaches the lookup.
    got = _refusal(lambda: crml.cancel_trained_model_inference_job(
        membershipIdentifier=first, trainedModelInferenceJobArn=job_arn
    ))
    assert got == (
        "ResourceNotFoundException",
        f"Trained Model Inference Job: {job_arn} does not exist.",
    ), f"cancelling under the ARN's own membership returned {got!r}"

    got = _refusal(lambda: crml.cancel_trained_model_inference_job(
        membershipIdentifier=second, trainedModelInferenceJobArn=job_arn
    ))
    assert got == (
        "ValidationException",
        f"Resource {job_arn} must belong to membership Id {second}.",
    ), f"cancelling under a membership the ARN does not name returned {got!r}"

    for membership in (first, second):
        jobs = crml.list_trained_model_inference_jobs(membershipIdentifier=membership)
        assert jobs["trainedModelInferenceJobs"] == [], (
            f"membership listing gained jobs after refused cancels: {jobs['trainedModelInferenceJobs']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
