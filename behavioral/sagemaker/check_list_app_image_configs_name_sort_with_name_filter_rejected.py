"""list-app-image-configs-name-sort-with-name-filter-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-app-image-configs-name-sort-with-name-filter-rejected"
GROUP = "listing"
SERVICES = ["sagemaker"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _all_names(sm, **kwargs) -> list[str]:
    """Every AppImageConfig name a listing returns for ``kwargs``, following NextToken."""
    names: list[str] = []
    kwargs = dict(kwargs, MaxResults=100)
    for _ in range(20):
        page = sm.list_app_image_configs(**kwargs)
        names.extend(r["AppImageConfigName"] for r in page["AppImageConfigs"])
        token = page.get("NextToken")
        if not token:
            return names
        kwargs["NextToken"] = token
    raise AssertionError(f"ListAppImageConfigs kept paging after 20 pages; {len(names)} names so far")


def _poll_contains(ctx, read, name: str, what: str) -> list[str]:
    left = ctx.time_left()
    deadline = time.monotonic() + max(20.0, min(90.0, (left if left is not None else 120.0) - 30.0))
    while True:
        names = read()
        if name in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never listed the created config; it listed {len(names)} names")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAppImageConfigs refuses SortBy=Name combined with a NameContains filter, while the same
    filter sorted by CreationTime and a Name sort with no filter both list the config.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_ListAppImageConfigs.html
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-sortaic-")
    sm.create_app_image_config(
        AppImageConfigName=name,
        KernelGatewayImageConfig={"KernelSpecs": [{"Name": "python3", "DisplayName": "Python 3"}]},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: sm.delete_app_image_config(AppImageConfigName=name), "ResourceNotFound"))

    filtered = _poll_contains(
        ctx,
        lambda: _all_names(sm, NameContains=name, SortBy="CreationTime", SortOrder="Ascending"),
        name,
        "the NameContains listing sorted by CreationTime",
    )
    assert filtered == [name], f"the NameContains listing returned {filtered!r}, expected only {name!r}"

    got = _refusal(
        lambda: sm.list_app_image_configs(NameContains=name, SortBy="Name", SortOrder="Ascending")
    )
    assert got == ("ValidationException", "Name cannot be used both as a SortBy and as a filter"), (
        f"a Name sort with a NameContains filter was refused with {got!r}"
    )

    unfiltered = _poll_contains(
        ctx,
        lambda: _all_names(sm, SortBy="Name", SortOrder="Ascending"),
        name,
        "the unfiltered Name-sorted listing",
    )
    assert unfiltered.count(name) == 1, f"the unfiltered listing names the config {unfiltered.count(name)} times"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
