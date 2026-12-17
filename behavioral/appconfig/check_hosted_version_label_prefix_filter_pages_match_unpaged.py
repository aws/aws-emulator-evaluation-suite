"""hosted-version-label-prefix-filter-pages-match-unpaged."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-version-label-prefix-filter-pages-match-unpaged"
GROUP = "hosted-versions"
SERVICES = ["appconfig"]

_TAG = {"sim2real": CHECK}
_ID = r"[a-z0-9]{4,7}"
# One version per label, in this order, plus one that carries no label at all.
_LABELS = ("v2", "v2-alpha", "v20-rc", "v3-alpha", "v2-beta", None)
_PAGE_CAP = 12


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pages(ac, app_id: str, profile_id: str, **filters) -> list[list[int]]:
    """Each page of version numbers, one item per page, following NextToken to the end."""
    pages: list[list[int]] = []
    token = None
    while len(pages) < _PAGE_CAP:
        page = ac.list_hosted_configuration_versions(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, MaxResults=1,
            **filters, **({"NextToken": token} if token else {}),
        )
        pages.append([item["VersionNumber"] for item in page["Items"]])
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"paging did not end within {_PAGE_CAP} pages: {pages!r}")


def _unpaged(ac, app_id: str, profile_id: str, **filters) -> dict[int, str | None]:
    page = ac.list_hosted_configuration_versions(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, **filters
    )
    assert "NextToken" not in page, f"a list of at most six versions returned a NextToken: {filters!r}"
    return {item["VersionNumber"]: item.get("VersionLabel") for item in page["Items"]}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A VersionLabel ending in '*' selects every hosted version whose label has that prefix, one
    without it only the exact label, and pages of one item concatenate to the unpaged answer.

    Reference: https://docs.aws.amazon.com/appconfig/2019-10-09/APIReference/API_ListHostedConfigurationVersions.html
    """
    ac = ctx.client("appconfig")
    app_id = ac.create_application(Name=ctx.unique_name("sim2real-lblf-app-"), Tags=_TAG)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_ID, app_id), f"CreateApplication returned an id of unexpected form: {app_id!r}"
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-lblf-cp-"), LocationUri="hosted",
        Tags=_TAG,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile_id),
        "ResourceNotFoundException"))
    assert re.fullmatch(_ID, profile_id), f"profile id has an unexpected form: {profile_id!r}"

    by_label: dict[str | None, int] = {}
    for n, label in enumerate(_LABELS, start=1):
        made = ac.create_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id,
            Content=f"release={n}\n".encode(), ContentType="text/plain",
            **({"VersionLabel": label} if label else {}),
        )
        number = made["VersionNumber"]
        ctx.on_cleanup(_teardown(
            lambda v=number: ac.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=v),
            "ResourceNotFoundException"))
        assert number == n, f"hosted version {n} of a new profile was numbered {number!r}"
        by_label[label] = number

    everything = _unpaged(ac, app_id, profile_id)
    assert everything == {v: k for k, v in by_label.items()}, (
        f"the unfiltered list maps versions to labels as {everything!r}"
    )

    cases = {
        "v2*": {"v2", "v2-alpha", "v20-rc", "v2-beta"},
        "v3*": {"v3-alpha"},
        "v2": {"v2"},
        "v2-": set(),
        "v2-alpha": {"v2-alpha"},
    }
    for flt, labels in cases.items():
        want = {by_label[label]: label for label in labels}
        unpaged = _unpaged(ac, app_id, profile_id, VersionLabel=flt)
        assert unpaged == want, (
            f"VersionLabel={flt!r} selected {unpaged!r}, expected {want!r}"
        )
        pages = _pages(ac, app_id, profile_id, VersionLabel=flt)
        flat = [n for page in pages for n in page]
        assert len(flat) == len(set(flat)), f"VersionLabel={flt!r} paged one version twice: {pages!r}"
        assert sorted(flat) == sorted(unpaged), (
            f"VersionLabel={flt!r} pages {pages!r} do not concatenate to the unpaged {sorted(unpaged)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
