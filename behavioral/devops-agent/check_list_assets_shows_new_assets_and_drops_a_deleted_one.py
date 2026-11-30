"""list-assets-shows-new-assets-and-drops-a-deleted-one."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-assets-shows-new-assets-and-drops-a-deleted-one"
GROUP = "pagination"
SERVICES = ["devops-agent"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


_SPACE_ID = re.compile(r"[a-zA-Z0-9-]{1,64}")
_ASSET_ID = re.compile(r"[a-zA-Z0-9_.-]{1,128}")


def _shaped(value, pattern: re.Pattern, what: str) -> str:
    """value, once it is a string matching the model's pattern for ``what``."""
    assert isinstance(value, str) and pattern.fullmatch(value), f"{what} is not a model-shaped id: {value!r}"
    return value


def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed(client, space_id: str, **filters) -> dict[str, dict]:
    """assetId -> listed asset, over every page of ListAssets."""
    seen: dict[str, dict] = {}
    kwargs = dict(filters, agentSpaceId=space_id, maxResults=50)
    for _ in range(40):
        page = client.list_assets(**kwargs)
        for item in page["items"]:
            seen[item["assetId"]] = item
        token = page.get("nextToken")
        if not token:
            return seen
        kwargs["nextToken"] = token
    raise AssertionError(f"ListAssets still issued a nextToken after 40 pages; saw {len(seen)} assets")


def _poll(read, done, what: str, budget_s: float = 60.0):
    """read() until done(result) holds; raise naming ``what`` and the last result otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {budget_s}s; last listing ids {sorted(result)!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListAssets lists a skill and an attachment created just before with their type and metadata,
    the assetType filter keeps only the skill, and a deleted attachment leaves the listing and is
    refused as not found by GetAsset and by a second DeleteAsset.

    Reference: https://docs.aws.amazon.com/devopsagent/latest/userguide/about-aws-devops-agent-managing-assets.html
    """
    client = ctx.client("devops-agent")
    space_id = _shaped(client.create_agent_space(
        name=ctx.unique_name("sim2real-devops-list-assets-"), tags={"sim2real": "list-assets"},
    )["agentSpace"]["agentSpaceId"], _SPACE_ID, "agentSpaceId")
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))

    skill_name = ctx.unique_name("sim2real-listed-skill-").lower()[:64]
    skill_id = _shaped(client.create_asset(
        agentSpaceId=space_id, assetType="skill",
        metadata={"name": skill_name, "description": "Lists what a listing shows.", "agent_types": ["GENERIC"]},
        content={"file": {"path": "SKILL.md", "body": {"text": "# Listed skill\n\nA skill to be listed.\n"}}},
    )["asset"]["assetId"], _ASSET_ID, "skill assetId")
    ctx.on_cleanup(_teardown(lambda: client.delete_asset(agentSpaceId=space_id, assetId=skill_id),
                             "ResourceNotFoundException"))

    note = "rows,of,a,small,csv\n"
    attachment_id = _shaped(client.create_asset(
        agentSpaceId=space_id, assetType="attachment",
        metadata={"filename": "notes.csv", "extension": "csv", "size": len(note.encode())},
        content={"file": {"path": "notes.csv", "body": {"text": note}}},
    )["asset"]["assetId"], _ASSET_ID, "attachment assetId")
    ctx.on_cleanup(_teardown(lambda: client.delete_asset(agentSpaceId=space_id, assetId=attachment_id),
                             "ResourceNotFoundException"))

    listing = _poll(lambda: _listed(client, space_id),
                    lambda seen: {skill_id, attachment_id} <= set(seen), "both new assets in ListAssets")
    skill = listing[skill_id]
    assert skill["assetType"] == "skill", f"listed skill has type {skill['assetType']!r}"
    assert skill["metadata"]["name"] == skill_name, f"listed skill metadata {skill['metadata']!r}"
    assert skill["version"] == 1, f"listed skill version {skill['version']!r}, expected 1"
    attachment = listing[attachment_id]
    assert attachment["assetType"] == "attachment", f"listed attachment has type {attachment['assetType']!r}"
    assert attachment["metadata"]["filename"] == "notes.csv", f"listed attachment metadata {attachment['metadata']!r}"

    skills_only = _poll(lambda: _listed(client, space_id, assetType="skill"),
                        lambda seen: skill_id in seen, "the skill in the assetType=skill listing")
    assert attachment_id not in skills_only, (
        f"the assetType=skill listing includes the attachment: {skills_only[attachment_id]!r}"
    )
    other_types = sorted({item["assetType"] for item in skills_only.values()} - {"skill"})
    assert not other_types, f"the assetType=skill listing carries other types {other_types!r}"

    client.delete_asset(agentSpaceId=space_id, assetId=attachment_id)
    after = _poll(lambda: _listed(client, space_id),
                  lambda seen: attachment_id not in seen, "the deleted attachment leaving ListAssets")
    assert skill_id in after, f"the untouched skill left the listing too: {sorted(after)!r}"

    gone = ("ResourceNotFoundException", f"Asset not found: {attachment_id}")
    read = _refusal(lambda: client.get_asset(agentSpaceId=space_id, assetId=attachment_id))
    assert read == gone, f"GetAsset of the deleted attachment answered {read!r}, expected {gone!r}"
    redelete = _refusal(lambda: client.delete_asset(agentSpaceId=space_id, assetId=attachment_id))
    assert redelete == gone, f"a second DeleteAsset of the attachment answered {redelete!r}, expected {gone!r}"
    kept = client.get_asset(agentSpaceId=space_id, assetId=skill_id)["asset"]
    assert kept["assetId"] == skill_id, f"GetAsset of the untouched skill returned id {kept['assetId']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
