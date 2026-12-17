"""list-agent-spaces-refuses-forged-token-but-resumes-issued-one."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-agent-spaces-refuses-forged-token-but-resumes-issued-one"
GROUP = "agent-space-listing"
SERVICES = ["devops-agent"]

SPACE_ID = re.compile(r"^[a-zA-Z0-9-]{1,64}$")
FORGED_TOKEN = "Zm9yZ2VkLXBhZ2UtbWFya2VyLTAwMDE="
MAX_PAGES = 60


def _drop_space(client, space_id: str):
    """Delete one agent space; an already-absent space is the only tolerated refusal."""
    def undo() -> None:
        try:
            client.delete_agent_space(agentSpaceId=space_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` raises; a success fails the check with its result."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {result!r}")


def _one_item_walk(client) -> list[dict]:
    """Every one-item page of ListAgentSpaces, each with the token that fetched it."""
    pages: list[dict] = []
    token = None
    while len(pages) < MAX_PAGES:
        kwargs = {"maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        resp = client.list_agent_spaces(**kwargs)
        pages.append({"sent": token, "items": resp["agentSpaces"], "next": resp.get("nextToken")})
        token = resp.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListAgentSpaces kept issuing a nextToken past {MAX_PAGES} one-item pages")


def _walk_until_listed(ctx, client, wanted: set[str]) -> list[dict]:
    """Walk the pages until every wanted id is listed; a list after a create may lag."""
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 900.0) - 60.0))
    while True:
        pages = _one_item_walk(client)
        seen = {item["agentSpaceId"] for page in pages for item in page["items"]}
        if wanted <= seen:
            return pages
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(wanted - seen)} of {len(wanted)} created spaces never listed")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAgentSpaces at maxResults 1 pages to each created space once and resumes from the token it
    issued, while a well-formed token it never issued is refused with a ValidationException.
    """
    client = ctx.client("devops-agent")
    created: dict[str, tuple[str, str]] = {}
    for label in ("north", "south"):
        name = ctx.unique_name(f"sim2real-behav-roster-{label}-")
        description = f"listed space {label}"
        space = client.create_agent_space(
            name=name, description=description, tags={"sim2real": CHECK}
        )["agentSpace"]
        space_id = space["agentSpaceId"]
        ctx.on_cleanup(_drop_space(client, space_id))
        assert SPACE_ID.fullmatch(space_id), f"CreateAgentSpace returned an id of shape {len(space_id)} chars"
        created[space_id] = (name, description)

    pages = _walk_until_listed(ctx, client, set(created))
    oversized = [len(p["items"]) for p in pages if len(p["items"]) > 1]
    assert not oversized, f"maxResults=1 pages held {oversized} items"
    listed = [item for p in pages for item in p["items"]]
    for space_id, (name, description) in created.items():
        mine = [item for item in listed if item["agentSpaceId"] == space_id]
        assert len(mine) == 1, f"a created space was listed {len(mine)} times in the one-item walk"
        assert (mine[0]["name"], mine[0].get("description")) == (name, description), (
            f"listed name/description {(mine[0]['name'], mine[0].get('description'))!r}, "
            f"created {(name, description)!r}"
        )

    resumed = next(p for p in pages if p["sent"])
    assert len(resumed["items"]) == 1, f"a page fetched by an issued nextToken held {len(resumed['items'])} items"

    got = _refused(lambda: client.list_agent_spaces(maxResults=1, nextToken=FORGED_TOKEN))
    assert got == ("ValidationException", "Invalid `nextToken` provided."), f"a nextToken ListAgentSpaces never issued answered {got!r}"

    after = client.list_agent_spaces(maxResults=1, nextToken=resumed["sent"])["agentSpaces"]
    assert len(after) == 1, f"the issued nextToken, re-sent after the refusal, returned {len(after)} items"
    assert after[0]["agentSpaceId"] == resumed["items"][0]["agentSpaceId"], (
        "the issued nextToken, re-sent after the refusal, returned a different space than it fetched before"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
