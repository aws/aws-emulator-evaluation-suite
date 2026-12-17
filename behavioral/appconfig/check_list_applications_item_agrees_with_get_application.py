"""list-applications-item-agrees-with-get-application."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-applications-item-agrees-with-get-application"
GROUP = "representation"
SERVICES = ["appconfig"]

_TAGS = {"sim2real": "list-get-application"}
_ID = "[a-z0-9]{4,7}"


def _teardown(undo, *not_found):
    """A cleanup that returns only on the resource's own not-found codes and raises otherwise."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _view(record: dict) -> dict:
    """The members a listing item and a Get share, absent ones kept absent."""
    return {k: record[k] for k in ("Id", "Name", "Description") if k in record}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For each application, the ListApplications item and GetApplication agree on Id, Name and
    Description, including an application created with no Description at all.
    """
    ac = ctx.client("appconfig")
    described_name = ctx.unique_name("sim2real-lga-desc-")
    plain_name = ctx.unique_name("sim2real-lga-plain-")
    described = ac.create_application(Name=described_name, Description="ledger reader settings",
                                      Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, described), (
        f"CreateApplication returned application id {described!r}, not {_ID}")
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=described),
                             "ResourceNotFoundException"))
    plain = ac.create_application(Name=plain_name, Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, plain), (
        f"CreateApplication returned application id {plain!r}, not {_ID}")
    assert plain != described, "two CreateApplication calls returned the same id"
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=plain),
                             "ResourceNotFoundException"))

    expected = {
        described: {"Id": described, "Name": described_name, "Description": "ledger reader settings"},
        plain: {"Id": plain, "Name": plain_name},
    }
    fetched = {}
    for app_id, want in expected.items():
        fetched[app_id] = _view(ac.get_application(ApplicationId=app_id))
        assert fetched[app_id] == want, (
            f"GetApplication returned {fetched[app_id]!r}, the create set {want!r}")

    listed = {
        item["Id"]: _view(item)
        for page in ac.get_paginator("list_applications").paginate(PaginationConfig={"PageSize": 50})
        for item in page["Items"]
        if item["Id"] in expected
    }
    assert set(listed) == set(expected), (
        f"ListApplications returned {len(listed)} of the {len(expected)} applications created")
    for app_id in expected:
        assert listed[app_id] == fetched[app_id], (
            f"the ListApplications item {listed[app_id]!r} differs from GetApplication "
            f"{fetched[app_id]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
