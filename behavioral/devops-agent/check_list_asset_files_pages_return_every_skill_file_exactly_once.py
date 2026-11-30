"""list-asset-files-pages-return-every-skill-file-exactly-once."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-asset-files-pages-return-every-skill-file-exactly-once"
GROUP = "asset-paging"
SERVICES = ["devops-agent"]

_PAGE = 2
_REFERENCES = ("references/alarms.md", "references/dashboards.md",
               "references/escalation.md", "references/runbook.md")


def _gone_ok(delete, *missing_codes: str):
    """Cleanup that runs ``delete``; only the listed not-found codes are swallowed."""

    def _go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return _go


def _walk(client, space_id: str, asset_id: str) -> list[list[str]]:
    """Every page of ListAssetFiles at ``_PAGE`` items, each as the list of paths it held."""
    pages: list[list[str]] = []
    kwargs = {"agentSpaceId": space_id, "assetId": asset_id, "maxResults": _PAGE}
    for _ in range(20):
        resp = client.list_asset_files(**kwargs)
        pages.append([f["path"] for f in resp["items"]])
        token = resp.get("nextToken")
        if not token:
            return pages
        kwargs["nextToken"] = token
    raise AssertionError(f"ListAssetFiles still issued a nextToken after 20 pages: {pages!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Paging a five-file skill two files at a time walks pages of at most two until one carries no
    nextToken, and together they return each file the skill holds once, none repeated or lost.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-dagent-files-"), tags={"sim2real": "asset-paging"},
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_gone_ok(lambda: client.delete_agent_space(agentSpaceId=space_id),
                            "ResourceNotFoundException"))

    asset_id = client.create_asset(
        agentSpaceId=space_id, assetType="skill",
        metadata={"name": "paging-skill", "description": "A skill with several reference files.",
                  "agent_types": ["GENERIC"]},
        content={"file": {"path": "SKILL.md", "body": {"text": "# Paging skill\n\nSee references."}}},
    )["asset"]["assetId"]
    ctx.on_cleanup(_gone_ok(lambda: client.delete_asset(agentSpaceId=space_id, assetId=asset_id),
                            "ResourceNotFoundException"))

    for path in _REFERENCES:
        client.create_asset_file(agentSpaceId=space_id, assetId=asset_id, path=path,
                                 content={"text": f"# {path}\n"})
    expected = {"SKILL.md", *_REFERENCES}

    pages = _walk(client, space_id, asset_id)
    oversized = [p for p in pages if len(p) > _PAGE]
    assert not oversized, f"pages larger than maxResults={_PAGE}: {oversized!r}"
    seen = [path for page in pages for path in page]
    assert len(seen) == len(set(seen)), f"a path came back on more than one page: {pages!r}"
    assert set(seen) == expected, (
        f"paged walk returned {sorted(seen)!r}, the skill holds {sorted(expected)!r}"
    )
    assert len(pages) >= 3, f"five files at two per page fit in {len(pages)} page(s): {pages!r}"

    unpaged = client.list_asset_files(agentSpaceId=space_id, assetId=asset_id)
    assert "nextToken" not in unpaged, f"unpaged listing of five files still paged: {unpaged!r}"
    assert {f["path"] for f in unpaged["items"]} == expected, (
        f"unpaged listing {sorted(f['path'] for f in unpaged['items'])!r} != {sorted(expected)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
