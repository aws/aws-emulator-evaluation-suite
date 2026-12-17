"""describe-repository-creation-templates-unissued-token-rejected."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-repository-creation-templates-unissued-token-rejected"
GROUP = "pagination"
SERVICES = ["ecr"]

_MAX_PAGES = 100


def _rejection(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got {reply!r}")


def _drop_template(ecr, prefix: str):
    def undo() -> None:
        try:
            ecr.delete_repository_creation_template(prefix=prefix)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TemplateNotFoundException":
                raise
    return undo


def _page_through(ecr) -> tuple[list, int]:
    """All template prefixes one per page, and how many tokens the walk was issued."""
    prefixes, token, issued = [], None, 0
    for _ in range(_MAX_PAGES):
        kwargs = {"maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = ecr.describe_repository_creation_templates(**kwargs)
        batch = page["repositoryCreationTemplates"]
        assert len(batch) <= 1, f"maxResults=1 returned {len(batch)} templates"
        prefixes.extend(t["prefix"] for t in batch)
        token = page.get("nextToken")
        if not token:
            return prefixes, issued
        issued += 1
    raise AssertionError(f"still paging templates after {_MAX_PAGES} pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Templates paged one at a time list each own prefix once and match the unpaged list, while a
    nextToken the registry never issued is refused with InvalidParameterException.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_DescribeRepositoryCreationTemplates.html
    """
    ecr = ctx.client("ecr")
    stem = ctx.unique_name("sim2real-rctpage-").lower()
    own = [f"{stem}/p{i}" for i in range(3)]
    for prefix in own:
        ecr.create_repository_creation_template(
            prefix=prefix, appliedFor=["PULL_THROUGH_CACHE"], description="paging subject",
        )
        ctx.on_cleanup(_drop_template(ecr, prefix))

    deadline = time.monotonic() + 60
    while True:
        walked, issued = _page_through(ecr)
        if set(own) <= set(walked) or time.monotonic() > deadline:
            break
        time.sleep(1)
    mine = sorted(p for p in walked if p.startswith(stem + "/"))
    assert mine == sorted(own), f"the one-per-page walk listed own prefixes {mine!r}, expected {sorted(own)!r}"
    assert len(walked) == len(set(walked)), "the one-per-page walk listed a template twice"
    assert issued >= len(own) - 1, f"three own templates one per page drew only {issued} token(s)"

    unpaged = ecr.describe_repository_creation_templates(maxResults=1000)
    assert unpaged.get("nextToken") is None or len(unpaged["repositoryCreationTemplates"]) == 1000, (
        "a short unpaged answer still issued a token"
    )
    mine_unpaged = sorted(t["prefix"] for t in unpaged["repositoryCreationTemplates"]
                          if t["prefix"].startswith(stem + "/"))
    assert mine_unpaged == mine, f"unpaged own prefixes {mine_unpaged!r} differ from paged {mine!r}"

    forged = base64.b64encode(f"{stem}/p1".encode()).decode()
    code, message = _rejection(
        lambda: ecr.describe_repository_creation_templates(maxResults=1, nextToken=forged)
    )
    assert (code, message) == (
        "InvalidParameterException",
        "Invalid parameter at 'NextToken' failed to satisfy constraint: 'Invalid next token provided'",
    ), f"an unissued token answered {code!r}: {message!r}"

    filtered = ecr.describe_repository_creation_templates(prefixes=own)["repositoryCreationTemplates"]
    assert sorted(t["prefix"] for t in filtered) == sorted(own), (
        f"the same read without the token, filtered to own prefixes, gave {[t['prefix'] for t in filtered]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
