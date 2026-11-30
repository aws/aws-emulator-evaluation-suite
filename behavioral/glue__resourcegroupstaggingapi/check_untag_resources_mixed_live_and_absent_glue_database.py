"""untag-resources-mixed-live-and-absent-glue-database."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resources-mixed-live-and-absent-glue-database"
GROUP = "partial-batch-results"
SERVICES = ["glue", "resourcegroupstaggingapi"]


def _teardown(undo, *not_found: str):
    """Cleanup running undo(); only the resource's own not_found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A mixed UntagResources batch removes the requested key from the existing Glue database,
    keeps its second key, and lists only the missing database as failed, carrying the
    EntityNotFoundException, 400 and message Glue itself returns for that name.
    """
    glue = ctx.client("glue")
    rgt = ctx.client("resourcegroupstaggingapi")

    def database_arn(name: str) -> str:
        return f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{name}"

    present = ctx.unique_name("sim2real-behav-glue-untag-db-")
    glue.create_database(DatabaseInput={"Name": present})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=present), "EntityNotFoundException"))
    present_arn = database_arn(present)

    stays = ctx.unique_name("sim2real-behav-kept-")
    goes = ctx.unique_name("sim2real-behav-removed-")
    glue.tag_resource(ResourceArn=present_arn, TagsToAdd={stays: "kept", goes: "removed"})

    # A name this check never creates, so Glue has no database behind its ARN.
    missing = ctx.unique_name("sim2real-behav-glue-untag-db-")
    missing_arn = database_arn(missing)
    not_found_text = f"Database {missing} not found."

    reply = rgt.untag_resources(ResourceARNList=[present_arn, missing_arn], TagKeys=[goes])
    want_failures = {
        missing_arn: {
            "StatusCode": 400,
            "ErrorCode": "EntityNotFoundException",
            "ErrorMessage": not_found_text,
        }
    }
    assert reply["FailedResourcesMap"] == want_failures, (
        f"mixed batch: want failures {want_failures!r} (missing database only), "
        f"got {reply['FailedResourcesMap']!r}"
    )

    tags_now = glue.get_tags(ResourceArn=present_arn)["Tags"]
    assert tags_now == {stays: "kept"}, (
        f"Glue tags of the existing database after the mixed batch: want {{{stays!r}: 'kept'}}, "
        f"got {tags_now!r}"
    )

    # Control: re-add the key and untag the existing database alone; nothing is reported failed.
    glue.tag_resource(ResourceArn=present_arn, TagsToAdd={goes: "removed"})
    solo = rgt.untag_resources(ResourceARNList=[present_arn], TagKeys=[goes])
    assert solo["FailedResourcesMap"] == {}, (
        f"single-resource batch: want no failures, got {solo['FailedResourcesMap']!r}"
    )
    tags_after_solo = glue.get_tags(ResourceArn=present_arn)["Tags"]
    assert tags_after_solo == {stays: "kept"}, (
        f"Glue tags after the single-resource batch: want {{{stays!r}: 'kept'}}, "
        f"got {tags_after_solo!r}"
    )

    # The batch did not bring the missing database into being.
    direct = _error(lambda: glue.get_database(Name=missing))
    assert direct == ("EntityNotFoundException", f"Database {missing} not found."), (
        f"GetDatabase on the missing name: want EntityNotFoundException with "
        f"'Database {missing} not found.', got {direct!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
