"""connection-group-get-after-delete-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connection-group-get-after-delete-rejected"
GROUP = "lifecycle"
SERVICES = ["cloudfront"]

_GONE_WAIT_S = 180.0
_MISSING = "The specified connection group does not exist."


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_group(cf, group_id):
    """Disable the group if needed, then delete it; a group already gone is done."""
    try:
        got = cf.get_connection_group(Identifier=group_id)
        etag = got["ETag"]
        if got["ConnectionGroup"]["Enabled"]:
            etag = cf.update_connection_group(Id=group_id, IfMatch=etag, Enabled=False)["ETag"]
        cf.delete_connection_group(Id=group_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise


def _until_gone(cf, group_id):
    """Read the group by id until it is refused as missing; raise if it outlasts the wait."""
    deadline = time.monotonic() + _GONE_WAIT_S
    while True:
        try:
            cf.get_connection_group(Identifier=group_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFound":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"the deleted group still reads after {_GONE_WAIT_S}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After DeleteConnectionGroup, GetConnectionGroup by id and by name fails with EntityNotFound,
    while an untouched sibling group still reads; the deleted group no longer lists.
    """
    cf = ctx.client("cloudfront")
    doomed_name = ctx.unique_name("sim2real-cgdel-")
    kept_name = ctx.unique_name("sim2real-cgkeep-")
    tag_set = {"Items": [{"Key": "sim2real", "Value": CHECK}]}

    doomed = cf.create_connection_group(Name=doomed_name, Enabled=False, Tags=tag_set)
    doomed_id = doomed["ConnectionGroup"]["Id"]
    ctx.on_cleanup(lambda g=doomed_id: _drop_group(cf, g))
    kept = cf.create_connection_group(Name=kept_name, Enabled=False, Tags=tag_set)
    kept_id = kept["ConnectionGroup"]["Id"]
    ctx.on_cleanup(lambda g=kept_id: _drop_group(cf, g))
    assert re.fullmatch(r"cg_[0-9A-Za-z]+", doomed_id), f"create returned Id {doomed_id!r}"
    assert doomed_id != kept_id, f"two creates returned the same Id {doomed_id!r}"

    by_id = cf.get_connection_group(Identifier=doomed_id)
    assert by_id["ConnectionGroup"]["Name"] == doomed_name, (
        f"get by id returned Name {by_id['ConnectionGroup']['Name']!r}, created {doomed_name!r}"
    )
    by_name = cf.get_connection_group(Identifier=doomed_name)["ConnectionGroup"]
    assert by_name["Id"] == doomed_id, f"get by name returned Id {by_name['Id']!r}, created {doomed_id!r}"

    cf.delete_connection_group(Id=doomed_id, IfMatch=by_id["ETag"])
    _until_gone(cf, doomed_id)

    got = _refusal(lambda: cf.get_connection_group(Identifier=doomed_id))
    assert got == ("EntityNotFound", _MISSING), f"get by id of the deleted group answered {got!r}"
    got = _refusal(lambda: cf.get_connection_group(Identifier=doomed_name))
    assert got == ("EntityNotFound", _MISSING), f"get by name of the deleted group answered {got!r}"
    got = _refusal(lambda: cf.delete_connection_group(Id=doomed_id, IfMatch=by_id["ETag"]))
    assert got == ("EntityNotFound", _MISSING), f"a second delete of the group answered {got!r}"

    survivor = cf.get_connection_group(Identifier=kept_id)["ConnectionGroup"]
    assert (survivor["Id"], survivor["Name"]) == (kept_id, kept_name), (
        f"the sibling group reads {survivor['Id']!r}/{survivor['Name']!r} after the delete"
    )

    deadline = time.monotonic() + _GONE_WAIT_S
    while True:
        listed = _listed(cf, {doomed_id, kept_id})
        if listed == {kept_id} or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert listed == {kept_id}, (
        f"ListConnectionGroups showed {len(listed)} of the two groups, the deleted one "
        f"{'among them' if doomed_id in listed else 'absent'}; expected only the sibling"
    )


def _listed(cf, ids):
    """Which of ``ids`` ListConnectionGroups returns, across every page."""
    seen = set()
    marker = None
    while True:
        page = cf.list_connection_groups(**({"Marker": marker} if marker else {}))
        seen |= {g["Id"] for g in page.get("ConnectionGroups", []) if g["Id"] in ids}
        marker = page.get("NextMarker")
        if not marker:
            return seen


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
