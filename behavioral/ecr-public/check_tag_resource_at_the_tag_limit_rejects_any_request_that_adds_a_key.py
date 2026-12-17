"""tag-resource-at-the-tag-limit-rejects-any-request-that-adds-a-key."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-at-the-tag-limit-rejects-any-request-that-adds-a-key"
GROUP = "tagging"
SERVICES = ["ecr-public"]

_LIMIT = 50
_OVER = ("TooManyTagsException", "The number of tags exceeds the limit")


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; a call that is accepted fails the check."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, yet it returned {accepted!r}")


def _drop_when_gone(undo, missing_code):
    """Cleanup running ``undo``; only ``missing_code`` counts as already deleted."""

    def drop():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing_code:
                raise

    return drop


def _tag_map(ecr, arn):
    listed = ecr.list_tags_for_resource(resourceArn=arn)["tags"]
    return {t["Key"]: t["Value"] for t in listed}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """At 50 tags, a new value for a key the repository holds is stored in place, while a request
    adding any key (a case variant of a held key included) is refused whole, with nothing applied.

    Reference: https://docs.aws.amazon.com/AmazonECRPublic/latest/APIReference/API_TagResource.html
    """
    ecr = ctx.client("ecr-public")
    repo = ctx.unique_name("sim2real-taglimit-")
    held = [{"Key": "sim2real", "Value": CHECK}]
    held += [{"Key": f"slot-{n:02d}", "Value": "first"} for n in range(_LIMIT - 1)]
    arn = ecr.create_repository(repositoryName=repo, tags=held)["repository"]["repositoryArn"]
    ctx.on_cleanup(_drop_when_gone(
        lambda: ecr.delete_repository(repositoryName=repo), "RepositoryNotFoundException"))

    start = _tag_map(ecr, arn)
    assert len(start) == _LIMIT, f"the repository was created with {_LIMIT} tags, lists {len(start)}"

    # A held key re-tagged with a new value does not count against the limit.
    ecr.tag_resource(resourceArn=arn, tags=[{"Key": "slot-00", "Value": "second"}])
    replaced = _tag_map(ecr, arn)
    assert (len(replaced), replaced.get("slot-00")) == (_LIMIT, "second"), (
        f"after re-tagging slot-00 the repository lists {len(replaced)} tags, "
        f"slot-00={replaced.get('slot-00')!r}"
    )

    mixed = _refused(lambda: ecr.tag_resource(resourceArn=arn, tags=[
        {"Key": "slot-01", "Value": "second"}, {"Key": "extra-key", "Value": "x"}]))
    assert mixed == _OVER, f"a re-tag plus one new key at the limit answered {mixed!r}"

    variant = _refused(lambda: ecr.tag_resource(
        resourceArn=arn, tags=[{"Key": "SLOT-02", "Value": "x"}]))
    assert variant == _OVER, f"an upper-case variant of a held key at the limit answered {variant!r}"

    after = _tag_map(ecr, arn)
    assert after == replaced, (
        f"refused requests changed the tag set: slot-01={after.get('slot-01')!r}, "
        f"extra-key present={'extra-key' in after}, SLOT-02 present={'SLOT-02' in after}, "
        f"{len(after)} tags"
    )

    # One freed slot lets the same mixed request through, both of its tags applied.
    ecr.untag_resource(resourceArn=arn, tagKeys=["slot-48"])
    ecr.tag_resource(resourceArn=arn, tags=[
        {"Key": "slot-01", "Value": "second"}, {"Key": "extra-key", "Value": "x"}])
    final = _tag_map(ecr, arn)
    assert len(final) == _LIMIT and final.get("slot-01") == "second" and (
        final.get("extra-key") == "x") and "slot-48" not in final, (
        f"after freeing slot-48 the mixed request left {len(final)} tags, "
        f"slot-01={final.get('slot-01')!r}, extra-key={final.get('extra-key')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
