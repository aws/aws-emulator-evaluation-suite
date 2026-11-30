"""add-tags-to-parameter-tag-list-bounds-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-to-parameter-tag-list-bounds-rejected"
GROUP = "tagging"
SERVICES = ["ssm"]

TAG_LIST_CEILING = 1000


def _refused(call):
    """(code, message) for a call that must fail; it succeeding is reported as the failure."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call went through when a refusal was expected: {got!r}")


def _delete_if_present(ssm, name):
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _tag_map(ssm, name):
    listed = ssm.list_tags_for_resource(ResourceType="Parameter", ResourceId=name)["TagList"]
    return {t["Key"]: t["Value"] for t in listed}


def _batch(count, label):
    return [{"Key": f"{label}-{i:04d}", "Value": "x"} for i in range(count)]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddTagsToResource refuses 1001 tags against the 1000-entry list bound and 1000 against a
    200-entry bound on the added tags; neither refused request attaches a tag.
    """
    ssm = ctx.client("ssm")
    name = "/" + ctx.unique_name("sim2real-tagbound-") + "/param"

    ssm.put_parameter(Name=name, Value="tag-bounds", Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _delete_if_present(ssm, name))

    ssm.add_tags_to_resource(ResourceType="Parameter", ResourceId=name,
                             Tags=[{"Key": "added", "Value": "one"}])
    expected = {"sim2real": CHECK, "added": "one"}
    current = {}
    for attempt in range(8):
        current = _tag_map(ssm, name)
        if current == expected:
            break
        time.sleep(min(2 ** attempt, 8))
    assert current == expected, f"after adding one tag the parameter carries {current!r}"

    over = _batch(TAG_LIST_CEILING + 1, "over")
    code, message = _refused(lambda: ssm.add_tags_to_resource(
        ResourceType="Parameter", ResourceId=name, Tags=over))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'tags' failed to satisfy constraint: Member "
        "must have length less than or equal to 1000",
    ), f"{len(over)} tags gave {code!r}: {message!r}"

    at_ceiling = _batch(TAG_LIST_CEILING, "full")
    code, message = _refused(lambda: ssm.add_tags_to_resource(
        ResourceType="Parameter", ResourceId=name, Tags=at_ceiling))
    head = "1 validation error detected: Value '{"
    tail = ("}' at 'addedTags' failed to satisfy constraint: Member must have length less than "
            "or equal to 200")
    framed = message.startswith(head) and message.endswith(tail)
    assert (code, framed) == ("ValidationException", True), (
        f"{len(at_ceiling)} tags gave {code!r}: {message[:300]!r}"
    )
    # The rejected map is echoed in no documented order, so its entries compare as a set.
    echoed = message[len(head):len(message) - len(tail)]
    sent = {f"{t['Key']}={t['Value']}" for t in at_ceiling}
    assert set(echoed.split(", ")) == sent, (
        f"the refusal echoed {len(echoed.split(', '))} entries, not the {len(sent)} tags sent"
    )
    assert (code, message) == ("ValidationException", f"{head}{echoed}{tail}"), message[:300]

    after = _tag_map(ssm, name)
    assert after == expected, f"refused tag requests left the parameter carrying {sorted(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
