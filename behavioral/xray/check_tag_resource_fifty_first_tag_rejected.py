"""tag-resource-fifty-first-tag-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-fifty-first-tag-rejected"
GROUP = "tags"
SERVICES = ["xray"]

_LIMIT = 50


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, but it returned {result!r}")


def _tag_map(xr, arn: str) -> dict:
    """Every tag on ``arn``, following NextToken."""
    found = {}
    kwargs = {"ResourceARN": arn}
    for _ in range(20):
        page = xr.list_tags_for_resource(**kwargs)
        found.update({t["Key"]: t["Value"] for t in page["Tags"]})
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"ListTagsForResource kept paging past 20 pages for a {len(found)}-tag group")


def _delete_group(xr, name: str) -> None:
    xr.delete_group(GroupName=name)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group holds at most 50 user tags: re-valuing a key at 50 is accepted, a 51st key is refused
    with InvalidRequestException and not stored, and the same tag is accepted once a key is removed.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-tagging.html
    """
    xr = ctx.client("xray")
    name = ctx.unique_name("sim2real-xtl-")
    created = xr.create_group(
        GroupName=name,
        FilterExpression='service("sim2real-tag-limit")',
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _delete_group(xr, n))
    arn = created["Group"]["GroupARN"]

    fill = [{"Key": f"limit-{i:02d}", "Value": f"v{i}"} for i in range(1, _LIMIT)]
    xr.tag_resource(ResourceARN=arn, Tags=fill)
    at_limit = _tag_map(xr, arn)
    assert len(at_limit) == _LIMIT, f"expected {_LIMIT} tags after filling, got {len(at_limit)}"
    assert at_limit.get("sim2real") == CHECK, f"the create-time tag was lost: {at_limit.get('sim2real')!r}"

    # Re-valuing an existing key does not add a tag, so it is accepted at the limit.
    xr.tag_resource(ResourceARN=arn, Tags=[{"Key": "limit-01", "Value": "revalued"}])
    revalued = _tag_map(xr, arn)
    assert revalued.get("limit-01") == "revalued", (
        f"limit-01 should read 'revalued' after the overwrite, got {revalued.get('limit-01')!r}"
    )
    assert len(revalued) == _LIMIT, f"an overwrite changed the tag count to {len(revalued)}"

    extra = [{"Key": "limit-extra", "Value": "one-too-many"}]
    got = _refusal(lambda: xr.tag_resource(ResourceARN=arn, Tags=extra))
    want = (
        "InvalidRequestException",
        f"The resultant tag set must not have more than {_LIMIT} user tags.",
    )
    assert got == want, f"a 51st tag key should be refused as {want!r}, got {got!r}"
    after_refusal = _tag_map(xr, arn)
    assert "limit-extra" not in after_refusal, "the refused tag was stored anyway"
    assert len(after_refusal) == _LIMIT, f"the refused call changed the count to {len(after_refusal)}"

    xr.untag_resource(ResourceARN=arn, TagKeys=["limit-49"])
    xr.tag_resource(ResourceARN=arn, Tags=extra)
    final = _tag_map(xr, arn)
    assert final.get("limit-extra") == "one-too-many", (
        f"with room for one more, the same tag should be stored, got {final.get('limit-extra')!r}"
    )
    assert "limit-49" not in final, "the removed key limit-49 is still listed"
    assert len(final) == _LIMIT, f"expected {_LIMIT} tags at the end, got {len(final)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
