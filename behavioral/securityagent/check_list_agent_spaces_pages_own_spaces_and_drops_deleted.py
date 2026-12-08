"""list-agent-spaces-pages-own-spaces-and-drops-deleted."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-agent-spaces-pages-own-spaces-and-drops-deleted"
GROUP = "state"
SERVICES = ["securityagent"]

_SPACE_ID = re.compile(r"^as-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_PAGE_CAP = 60


def _remove(sa, space_id: str) -> None:
    """Delete one agent space, treating only an id already gone as done."""
    try:
        sa.delete_agent_space(agentSpaceId=space_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _summaries(sa, page_size: int | None = None) -> tuple[dict, list[int]]:
    """Every agent space summary keyed by id, and the size of each page that carried them."""
    found: dict = {}
    sizes: list[int] = []
    token = None
    for _ in range(_PAGE_CAP):
        req = {}
        if page_size is not None:
            req["maxResults"] = page_size
        if token:
            req["nextToken"] = token
        page = sa.list_agent_spaces(**req)
        rows = page["agentSpaceSummaries"]
        sizes.append(len(rows))
        for row in rows:
            found[row["agentSpaceId"]] = row
        token = page.get("nextToken")
        if not token:
            return found, sizes
    raise AssertionError(f"ListAgentSpaces still returned a nextToken after {_PAGE_CAP} pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAgentSpaces pages one summary at a time under maxResults 1 and lists every space
    created, with its id, name and creation time, then stops listing a space once it is deleted.

    Reference: https://docs.aws.amazon.com/securityagent/latest/APIReference/API_ListAgentSpaces.html
    """
    sa = ctx.client("securityagent")
    made = {}
    for label in ("first", "second"):
        name = ctx.unique_name(f"sim2real-ls-{label}-")
        out = sa.create_agent_space(name=name, tags={"sim2real": CHECK})
        space_id = out["agentSpaceId"]
        ctx.on_cleanup(lambda sid=space_id: _remove(sa, sid))
        assert _SPACE_ID.match(space_id), f"agentSpaceId has an unexpected shape: {space_id!r}"
        assert isinstance(out.get("createdAt"), datetime.datetime), (
            f"CreateAgentSpace returned createdAt {out.get('createdAt')!r}, expected a timestamp"
        )
        made[space_id] = (name, out["createdAt"])
    assert len(made) == 2, f"two creates returned {len(made)} distinct ids: {sorted(made)!r}"

    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 90))
    while True:
        found, sizes = _summaries(sa, page_size=1)
        if set(made) <= set(found) or time.monotonic() > deadline:
            break
        time.sleep(2)
    missing = sorted(set(made) - set(found))
    assert not missing, f"{len(missing)} created agent space(s) never listed; listed {len(found)}"
    assert max(sizes) <= 1, f"maxResults 1 still returned pages of sizes {sizes!r}"
    assert len(sizes) >= 2, f"two spaces under maxResults 1 came back in {len(sizes)} page(s)"
    for space_id, (name, created) in made.items():
        row = found[space_id]
        assert row["name"] == name, f"summary name is {row['name']!r}, the space was named {name!r}"
        assert row.get("createdAt") == created, (
            f"summary createdAt {row.get('createdAt')!r} differs from the create's {created!r}"
        )
        assert isinstance(row.get("updatedAt"), datetime.datetime), (
            f"summary updatedAt is {row.get('updatedAt')!r}, expected a timestamp"
        )

    dropped, kept = sorted(made)
    sa.delete_agent_space(agentSpaceId=dropped)
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60))
    while True:
        found, _ = _summaries(sa)
        if dropped not in found or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert dropped not in found, "a deleted agent space is still listed by ListAgentSpaces"
    assert kept in found, "the agent space that was not deleted dropped out of ListAgentSpaces"
    assert found[kept]["name"] == made[kept][0], (
        f"the remaining space is listed as {found[kept]['name']!r}, expected {made[kept][0]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
