"""delete-thing-repeat-succeeds-and-recreate-mints-fresh-identity."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-thing-repeat-succeeds-and-recreate-mints-fresh-identity"
GROUP = "thing-lifecycle"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _members(response: dict) -> dict:
    """The response's modelled members, without the SDK's own metadata."""
    return {k: v for k, v in response.items() if k != "ResponseMetadata"}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteThing answers with no members, again for a name already deleted, and a thing recreated
    under that name is a new record: new thingId, version 1, none of the old attributes.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_DeleteThing.html
    """
    iot = ctx.client("iot")
    name = ctx.unique_name("sim2real-behav-redel-")

    first = iot.create_thing(thingName=name, attributePayload={"attributes": {"site": "north", "rack": "7"}})
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=name), "ResourceNotFoundException"))
    iot.update_thing(thingName=name, attributePayload={"attributes": {"rack": "8"}, "merge": True})
    before = iot.describe_thing(thingName=name)
    assert before["version"] == 2, f"the updated thing reads version {before['version']!r}, expected 2"
    assert before["attributes"] == {"site": "north", "rack": "8"}, (
        f"the merged attributes read {before['attributes']!r}, expected site=north rack=8"
    )

    deleted = iot.delete_thing(thingName=name, expectedVersion=2)
    assert _members(deleted) == {}, f"DeleteThing answered members {_members(deleted)!r}, expected none"

    gone = ("ResourceNotFoundException", f"Thing {ctx.account}:{name} not found.")
    got = _refusal(lambda: iot.describe_thing(thingName=name))
    assert got == gone, f"DescribeThing after the delete answered {got!r}, expected {gone!r}"

    # A delete of a name that no longer exists still succeeds, with no members.
    again = iot.delete_thing(thingName=name)
    assert _members(again) == {}, f"the repeated DeleteThing answered members {_members(again)!r}, expected none"
    got = _refusal(lambda: iot.describe_thing(thingName=name))
    assert got == gone, f"DescribeThing after the repeated delete answered {got!r}, expected {gone!r}"

    second = iot.create_thing(thingName=name)
    assert second["thingId"] != first["thingId"], "the recreated thing reuses the deleted thing's thingId"
    assert second["thingArn"] == first["thingArn"], (
        f"the recreated thing's ARN {second['thingArn']!r} differs from the name's ARN {first['thingArn']!r}"
    )
    fresh = iot.describe_thing(thingName=name)
    assert fresh["thingId"] == second["thingId"], "DescribeThing reads a thingId other than the one CreateThing returned"
    assert fresh["version"] == 1, f"the recreated thing reads version {fresh['version']!r}, expected 1"
    assert fresh["attributes"] == {}, f"the recreated thing carries attributes {fresh['attributes']!r}, expected none"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
