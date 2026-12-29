"""list-versions-answers-whole-list-whatever-max-results."""
from __future__ import annotations

import re

from botocore.config import Config

from behavioral_harness import tags

CHECK = "list-versions-answers-whole-list-whatever-max-results"
GROUP = "versions"
SERVICES = ["grafana"]

# A Grafana major.minor release number, as CreateWorkspace's grafanaVersion takes it.
_VERSION = re.compile(r"[1-9][0-9]*\.[0-9]+")


def _one_page(gr, **query) -> list:
    """The versions of a single ListVersions page, which must carry no nextToken."""
    page = gr.list_versions(**query)
    token = page.get("nextToken")
    assert token is None, f"ListVersions {query!r} returned a nextToken of {len(token)} characters"
    return page["grafanaVersions"]


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListVersions answers maxResults 1, and 0 and 101 outside the modelled 1-100 range, with the
    whole version list in one page without a nextToken, the same list an unparameterised call gives.

    Reference: https://docs.aws.amazon.com/grafana/latest/APIReference/API_ListVersions.html
    """
    # The SDK's own range check would stop 0 before it is sent.
    gr = ctx.client("grafana", config=Config(parameter_validation=False))

    whole = _one_page(gr)
    assert len(whole) >= 2, f"ListVersions listed fewer than two versions: {whole!r}"
    assert len(set(whole)) == len(whole), f"ListVersions listed a version twice: {whole!r}"
    odd = [v for v in whole if not (isinstance(v, str) and _VERSION.fullmatch(v))]
    assert not odd, f"ListVersions listed versions that are not major.minor numbers: {odd!r}"

    for size in (1, 0, 101):
        page = _one_page(gr, maxResults=size)
        assert sorted(page) == sorted(whole), (
            f"maxResults {size} listed {page!r}, not the unparameterised list {whole!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
