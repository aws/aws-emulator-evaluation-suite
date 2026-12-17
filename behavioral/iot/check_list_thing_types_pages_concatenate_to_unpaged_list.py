"""list-thing-types-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-thing-types-pages-concatenate-to-unpaged-list"
GROUP = "thing-type"
SERVICES = ["iot"]

_MAX_PAGES = 300
_COOLDOWN_S = 300


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _walk(iot, own: set, max_results=None) -> list:
    """Every page of ListThingTypes in order, keeping only this check's types."""
    seen: list = []
    token = None
    for _ in range(_MAX_PAGES):
        kwargs = {} if max_results is None else {"maxResults": max_results}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_thing_types(**kwargs)
        items = page["thingTypes"]
        if max_results is not None:
            assert len(items) <= max_results, f"a page of {max_results} held {len(items)} thing types"
        seen.extend(t for t in items if t["thingTypeName"] in own)
        token = page.get("nextToken")
        if not token:
            return seen
    raise AssertionError(f"ListThingTypes still returned a token after {_MAX_PAGES} pages")


def _names(items: list) -> list:
    return [t["thingTypeName"] for t in items]


def _poll_names(iot, own: set, want: set, max_results=None) -> list:
    """Re-walk until the own types listed equal ``want`` as a set; raise on timeout."""
    deadline = time.monotonic() + 60
    while True:
        items = _walk(iot, own, max_results)
        if set(_names(items)) == want:
            return items
        if time.monotonic() > deadline:
            raise AssertionError(f"after 60 s the listing held {_names(items)!r}, expected {sorted(want)!r}")
        time.sleep(2)


def _delete_after_cooldown(iot, name: str) -> None:
    """DeleteThingType, retried a bounded number of times while the deprecation cooldown runs out."""
    for attempt in range(6):
        try:
            iot.delete_thing_type(thingTypeName=name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 5:
                raise
            time.sleep(10)


# timing:real-time — cooldown: 300 s https://docs.aws.amazon.com/iot/latest/developerguide/delete-thing-types.html
@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:representation", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """ListThingTypes paged one type at a time yields the unpaged list, each type once and with the
    same deprecation state; types deleted once their cooldown passes leave every page."""
    iot = ctx.client("iot")
    created: list = []
    for i in range(3):
        name = ctx.unique_name(f"sim2real-ttpage{i}-")
        iot.create_thing_type(
            thingTypeName=name,
            thingTypeProperties={"thingTypeDescription": f"paging sample {i}"},
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(
            _teardown(lambda n=name: iot.delete_thing_type(thingTypeName=n), "ResourceNotFoundException")
        )
        created.append(name)
    own = set(created)

    iot.deprecate_thing_type(thingTypeName=created[0])
    deprecated_at = time.monotonic()

    unpaged = _poll_names(iot, own, own)
    paged = _poll_names(iot, own, own, max_results=1)
    assert len(_names(paged)) == len(own), f"a thing type appeared on two pages: {_names(paged)!r}"
    assert sorted(_names(paged)) == sorted(_names(unpaged)), (
        f"pages of one concatenated to {_names(paged)!r}, the unpaged list reads {_names(unpaged)!r}"
    )
    flags = {t["thingTypeName"]: t["thingTypeMetadata"]["deprecated"] for t in paged}
    assert flags == {created[0]: True, created[1]: False, created[2]: False}, (
        f"deprecated flags across the pages: {flags!r}"
    )
    unpaged_flags = {t["thingTypeName"]: t["thingTypeMetadata"]["deprecated"] for t in unpaged}
    assert unpaged_flags == flags, f"the unpaged list reads deprecated flags {unpaged_flags!r}"

    iot.deprecate_thing_type(thingTypeName=created[1])
    iot.deprecate_thing_type(thingTypeName=created[2])
    # AWS refuses DeleteThingType until five minutes after DeprecateThingType.
    time.sleep(max(0.0, _COOLDOWN_S - (time.monotonic() - deprecated_at)))
    _delete_after_cooldown(iot, created[0])

    remaining = _poll_names(iot, own, {created[1], created[2]}, max_results=1)
    assert sorted(_names(remaining)) == sorted(created[1:]), (
        f"after deleting one type the pages held {_names(remaining)!r}"
    )
    code, message = _refusal(lambda: iot.describe_thing_type(thingTypeName=created[0]))
    assert code == "ResourceNotFoundException", f"describing the deleted thing type gave {code!r}"
    message = message or ""
    assert message.startswith("Thing Type ") and message.endswith(f":{created[0]} not found."), (
        f"the not-found message does not name the deleted type: {message!r}"
    )

    for name in created[1:]:
        _delete_after_cooldown(iot, name)
    gone = _poll_names(iot, own, set(), max_results=1)
    assert gone == [], f"deleted thing types still listed: {_names(gone)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
