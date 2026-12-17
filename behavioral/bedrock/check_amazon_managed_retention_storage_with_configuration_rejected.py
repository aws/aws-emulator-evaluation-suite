"""amazon-managed-retention-storage-with-configuration-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "amazon-managed-retention-storage-with-configuration-rejected"
GROUP = "projects"
SERVICES = ["bedrock"]

_UNSET = "No retention storage configuration exists for this scope and provider."


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _answer(fn) -> tuple[str, str]:
    """("accepted", "") when ``fn`` succeeds, else the (code, message) of its ClientError."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "accepted", ""


def _leave_archived(br, project_id: str) -> None:
    """Archive the project unless it already is: archiving is a project's only end state."""
    try:
        state = br.get_project(projectIdentifier=project_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state != "archived":
        br.archive_project(projectIdentifier=project_id)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A project retention storage write naming the Amazon-managed destination is refused when it
    also carries a bucket and key, the provider's storage stays unset afterwards, and the same
    write without the bucket and key passes input validation.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_PutProjectDataRetentionStorage.html
    """
    br = ctx.client("bedrock")
    made = br.create_project(
        name=ctx.unique_name("sim2real-retam-"), tags=[{"key": "sim2real", "value": CHECK}]
    )
    project_id = made["id"]
    ctx.on_cleanup(lambda pid=project_id: _leave_archived(br, pid))

    cleared = br.delete_project_data_retention_storage(projectIdentifier=project_id, modelProvider="openai")
    cleared.pop("ResponseMetadata", None)
    assert cleared == {}, f"clearing the project's openai retention storage answered {cleared!r}"
    before = _refusal(
        lambda: br.get_project_data_retention_storage(projectIdentifier=project_id, modelProvider="openai")
    )
    assert before == ("ResourceNotFoundException", _UNSET), f"the new project's storage read {before!r}"

    destination = {
        "kmsKeyArn": f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{uuid.uuid4()}",
        "s3BucketArn": f"arn:aws:s3:::{ctx.unique_name('sim2real-retam-dest-')}",
        "s3BucketOwner": ctx.account,
    }
    got = _refusal(
        lambda: br.put_project_data_retention_storage(
            projectIdentifier=made["arn"], modelProvider="openai",
            storageDestination="amazon_managed", storageConfiguration=destination,
        )
    )
    assert got == (
        "ValidationException",
        "storageConfiguration must not be provided when storageDestination is amazon_managed.",
    ), f"an amazon_managed write carrying a bucket and key gave {got!r}"

    after = _refusal(
        lambda: br.get_project_data_retention_storage(projectIdentifier=project_id, modelProvider="openai")
    )
    assert after == before, f"after the refused write the storage read {after!r}, expected {before!r}"

    ctx.on_cleanup(
        lambda: br.delete_project_data_retention_storage(projectIdentifier=project_id, modelProvider="openai")
    )
    bare = _answer(
        lambda: br.put_project_data_retention_storage(
            projectIdentifier=made["arn"], modelProvider="openai", storageDestination="amazon_managed"
        )
    )
    assert bare[0] != "ValidationException", (
        f"the amazon_managed write without a bucket and key failed validation: {bare!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
