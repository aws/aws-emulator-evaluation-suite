"""list-asset-files-rejects-a-next-token-it-never-issued."""
from __future__ import annotations

import io
import re
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-asset-files-rejects-a-next-token-it-never-issued"
GROUP = "pagination"
SERVICES = ["devops-agent"]

_FORGED_TOKEN = "this-token-was-never-issued-by-list-asset-files"

_SPACE_ID = re.compile(r"[a-zA-Z0-9-]{1,64}")
_ASSET_ID = re.compile(r"[a-zA-Z0-9_.-]{1,128}")


def _shaped(value, pattern: re.Pattern, what: str) -> str:
    """value, once it is a string matching the model's pattern for ``what``."""
    assert isinstance(value, str) and pattern.fullmatch(value), f"{what} is not a model-shaped id: {value!r}"
    return value


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _skill_bundle(name: str) -> tuple[bytes, set[str]]:
    """A zip skill holding SKILL.md and two reference files, and the paths it holds."""
    files = {
        "SKILL.md": f"---\nname: {name}\ndescription: A bundle whose files are paged through.\n---\n\n# Bundle\n",
        "references/first.md": "# First reference\n",
        "references/second.md": "# Second reference\n",
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as bundle:
        for path, text in files.items():
            bundle.writestr(path, text)
    return buf.getvalue(), set(files)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListAssetFiles refuses a nextToken it never issued, while the tokens it issued walk every
    file of the asset exactly once, one per page, ending on a page with no nextToken.

    Reference: https://docs.aws.amazon.com/devopsagent/latest/APIReference/API_ListAssetFiles.html
    """
    client = ctx.client("devops-agent")
    space_id = _shaped(client.create_agent_space(
        name=ctx.unique_name("sim2real-devops-file-token-"), tags={"sim2real": "file-token"},
    )["agentSpace"]["agentSpaceId"], _SPACE_ID, "agentSpaceId")
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))

    skill_name = ctx.unique_name("sim2real-paged-skill-").lower()[:64]
    bundle, paths = _skill_bundle(skill_name)
    asset_id = _shaped(client.create_asset(
        agentSpaceId=space_id, assetType="skill",
        metadata={"agent_types": ["GENERIC"]},
        content={"zip": {"zipFile": bundle}},
    )["asset"]["assetId"], _ASSET_ID, "assetId")
    ctx.on_cleanup(_teardown(lambda: client.delete_asset(agentSpaceId=space_id, assetId=asset_id),
                             "ResourceNotFoundException"))

    page = client.list_asset_files(agentSpaceId=space_id, assetId=asset_id, maxResults=1)
    issued = page.get("nextToken")
    assert issued, f"a one-item page of a three-file asset issued no nextToken: {page!r}"

    code, message = _refusal(lambda: client.list_asset_files(
        agentSpaceId=space_id, assetId=asset_id, maxResults=1, nextToken=_FORGED_TOKEN))
    assert (code, message) == ("ValidationException", "Invalid pagination token"), (
        f"a never-issued nextToken was refused with {code!r}: {message!r}"
    )

    walked: list[str] = []
    for _ in range(10):
        assert len(page["items"]) == 1, f"a maxResults=1 page returned {len(page['items'])} files: {walked!r}"
        walked.extend(item["path"] for item in page["items"])
        token = page.get("nextToken")
        if not token:
            break
        page = client.list_asset_files(agentSpaceId=space_id, assetId=asset_id, maxResults=1, nextToken=token)
    else:
        raise AssertionError(f"ListAssetFiles still issued a nextToken after 10 pages: {walked!r}")
    assert len(walked) == len(paths), f"the walk took {len(walked)} pages for {len(paths)} files: {walked!r}"
    assert len(walked) == len(set(walked)), f"the walk repeated a file: {walked!r}"
    assert set(walked) == paths, f"the walk saw {sorted(walked)!r}, the asset holds {sorted(paths)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
