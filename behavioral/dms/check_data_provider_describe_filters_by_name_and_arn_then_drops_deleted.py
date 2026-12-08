"""data-provider-describe-filters-by-name-and-arn-then-drops-deleted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-provider-describe-filters-by-name-and-arn-then-drops-deleted"
GROUP = "representation"
SERVICES = ["dms"]

_NOT_FOUND = "ResourceNotFoundFault"
_NO_MATCH = (
    "DMS can't find Data Providers that match the provided filters. "
    "Change the filter values, and try again."
)
_GONE = (
    "DMS can't find the data provider. "
    "Check that it exists in your AWS Region or choose another data provider."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the provider's own not-found code means it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _describe(dms, values: list[str]) -> list[dict]:
    """Every data provider the ``data-provider-identifier`` filter matches, across pages."""
    found: list[dict] = []
    kwargs = {"Filters": [{"Name": "data-provider-identifier", "Values": values}]}
    while True:
        page = dms.describe_data_providers(**kwargs)
        found.extend(page["DataProviders"])
        marker = page.get("Marker")
        if not marker:
            return found
        kwargs["Marker"] = marker


def _create(dms, name: str, server: str, database: str) -> dict:
    return dms.create_data_provider(
        DataProviderName=name,
        Description="filter-subject",
        Engine="postgres",
        Virtual=True,
        Settings={"PostgreSqlSettings": {"ServerName": server, "Port": 5432,
                                         "DatabaseName": database}},
        Tags=[{"Key": "purpose", "Value": CHECK}],
    )["DataProvider"]


def _poll_names(dms, values: list[str], want: set[str], budget_s: float) -> set[str]:
    """Read the filter until it names exactly ``want``; raise with the last answer when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        got = {p["DataProviderName"] for p in _describe(dms, values)}
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"filter {values!r} named {sorted(got)!r}, expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DescribeDataProviders filtered by name or ARN returns exactly the matching providers with
    their stored settings; once one is deleted the filter stops naming it while its sibling stays,
    a modify of the deleted provider is refused, and its name is free for a new provider.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_DescribeDataProviders.html
    """
    dms = ctx.client("dms")
    arn_shape = re.compile(rf"^arn:aws[a-z-]*:dms:{ctx.region}:{ctx.account}:data-provider:[A-Z0-9]+$")

    kept_name = ctx.unique_name("dms-dp-kept-")
    gone_name = ctx.unique_name("dms-dp-gone-")

    kept = _create(dms, kept_name, "kept.example.com", "kept_db")
    ctx.on_cleanup(_teardown(
        lambda n=kept_name: dms.delete_data_provider(DataProviderIdentifier=n), _NOT_FOUND))
    assert arn_shape.match(kept["DataProviderArn"]), (
        f"CreateDataProvider returned an ARN of shape {kept['DataProviderArn'][:40]!r}...")

    gone = _create(dms, gone_name, "gone.example.com", "gone_db")
    ctx.on_cleanup(_teardown(
        lambda n=gone_name: dms.delete_data_provider(DataProviderIdentifier=n), _NOT_FOUND))
    assert arn_shape.match(gone["DataProviderArn"]), (
        f"CreateDataProvider returned an ARN of shape {gone['DataProviderArn'][:40]!r}...")
    assert gone["DataProviderArn"] != kept["DataProviderArn"], "two providers share one ARN"

    left = ctx.time_left()
    budget = max(30.0, min(120.0, (left if left is not None else 240.0) / 4))
    _poll_names(dms, [kept_name, gone_name], {kept_name, gone_name}, budget)

    by_name = _describe(dms, [kept_name])
    assert len(by_name) == 1, f"a name filter matched {len(by_name)} providers, expected 1"
    one = by_name[0]
    assert one["DataProviderArn"] == kept["DataProviderArn"], "the name filter returned another ARN"
    assert one["Engine"] == "postgres", f"Engine read back as {one['Engine']!r}"
    assert one["Virtual"] is True, f"Virtual read back as {one.get('Virtual')!r}"
    assert one["Description"] == "filter-subject", f"Description read back as {one.get('Description')!r}"
    pg = one["Settings"]["PostgreSqlSettings"]
    assert (pg["ServerName"], pg["Port"], pg["DatabaseName"]) == ("kept.example.com", 5432, "kept_db"), (
        f"PostgreSqlSettings read back as {pg!r}")

    by_arn = _describe(dms, [gone["DataProviderArn"]])
    assert [p["DataProviderName"] for p in by_arn] == [gone_name], (
        f"an ARN filter named {[p['DataProviderName'] for p in by_arn]!r}, expected the one provider")
    assert by_arn[0]["Settings"]["PostgreSqlSettings"]["DatabaseName"] == "gone_db", (
        f"the ARN filter returned settings {by_arn[0]['Settings']!r}")

    deleted = dms.delete_data_provider(DataProviderIdentifier=gone_name)["DataProvider"]
    assert deleted["DataProviderArn"] == gone["DataProviderArn"], "DeleteDataProvider echoed another ARN"

    _poll_names(dms, [kept_name, gone_name], {kept_name}, budget)

    got = _refusal(lambda: dms.describe_data_providers(
        Filters=[{"Name": "data-provider-identifier", "Values": [gone_name]}]))
    assert got == (_NOT_FOUND, _NO_MATCH), f"a filter naming only the deleted provider gave {got!r}"

    dead = _refusal(lambda: dms.modify_data_provider(
        DataProviderIdentifier=gone["DataProviderArn"], Description="after-delete"))
    assert dead == (_NOT_FOUND, _GONE), f"a modify of the deleted provider gave {dead!r}"

    still = _describe(dms, [kept["DataProviderArn"]])
    assert [p["DataProviderName"] for p in still] == [kept_name], (
        f"the sibling's ARN filter named {[p['DataProviderName'] for p in still]!r} after the delete")
    assert still[0]["Description"] == "filter-subject", (
        f"the sibling's Description read back as {still[0].get('Description')!r} after the delete")

    reused = _create(dms, gone_name, "reused.example.com", "reused_db")
    ctx.on_cleanup(_teardown(
        lambda a=reused["DataProviderArn"]: dms.delete_data_provider(DataProviderIdentifier=a),
        _NOT_FOUND))
    assert arn_shape.match(reused["DataProviderArn"]), (
        f"CreateDataProvider returned an ARN of shape {reused['DataProviderArn'][:40]!r}...")
    assert reused["DataProviderArn"] != gone["DataProviderArn"], (
        "the provider created under the freed name reuses the deleted provider's ARN")
    _poll_names(dms, [kept_name, gone_name], {kept_name, gone_name}, budget)
    again = _describe(dms, [gone_name])
    assert [p["DataProviderArn"] for p in again] == [reused["DataProviderArn"]], (
        "the freed name resolves to another provider than the one just created under it")
    assert again[0]["Settings"]["PostgreSqlSettings"]["DatabaseName"] == "reused_db", (
        f"the provider under the freed name carries settings {again[0]['Settings']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
