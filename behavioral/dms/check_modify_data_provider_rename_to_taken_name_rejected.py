"""modify-data-provider-rename-to-taken-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-data-provider-rename-to-taken-name-rejected"
GROUP = "negative-classes"
SERVICES = ["dms"]

_NOT_FOUND = "ResourceNotFoundFault"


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


def _read(dms, ident: str) -> dict:
    """The one data provider the ``data-provider-identifier`` filter matches for ``ident``."""
    found = dms.describe_data_providers(
        Filters=[{"Name": "data-provider-identifier", "Values": [ident]}])["DataProviders"]
    assert len(found) == 1, f"the filter for one provider matched {len(found)}"
    return found[0]


def _poll(dms, arn: str, want_name: str, want_port: int, budget_s: float) -> dict:
    """Read the provider by ARN until it carries ``want_name`` and ``want_port``."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _read(dms, arn)
        port = got["Settings"]["PostgreSqlSettings"].get("Port")
        if got["DataProviderName"] == want_name and port == want_port:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"provider read back as name={got['DataProviderName']!r} port={port!r}, "
                f"expected the modified name and port {want_port}")
        time.sleep(2)


def _create(dms, name: str, server: str) -> dict:
    return dms.create_data_provider(
        DataProviderName=name,
        Description="rename-subject",
        Engine="postgres",
        Virtual=True,
        Settings={"PostgreSqlSettings": {"ServerName": server, "Port": 5432,
                                         "DatabaseName": "orders"}},
        Tags=[{"Key": "purpose", "Value": CHECK}],
    )["DataProvider"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ModifyDataProvider renames a provider and merges a changed setting into the rest, but a rename
    to a name another provider holds is refused and leaves both providers as they were; once the
    holder moves to another name, the identical rename succeeds.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_ModifyDataProvider.html
    """
    dms = ctx.client("dms")
    arn_shape = re.compile(rf"^arn:aws[a-z-]*:dms:{ctx.region}:{ctx.account}:data-provider:[A-Z0-9]+$")
    left = ctx.time_left()
    budget = max(30.0, min(120.0, (left if left is not None else 240.0) / 4))

    first_name = ctx.unique_name("dms-dp-first-")
    other_name = ctx.unique_name("dms-dp-other-")
    renamed = ctx.unique_name("dms-dp-renamed-")
    moved = ctx.unique_name("dms-dp-moved-")

    first = _create(dms, first_name, "first.example.com")
    first_arn = first["DataProviderArn"]
    ctx.on_cleanup(_teardown(
        lambda a=first_arn: dms.delete_data_provider(DataProviderIdentifier=a), _NOT_FOUND))
    assert arn_shape.match(first_arn), f"CreateDataProvider returned an ARN shaped {first_arn[:40]!r}..."

    other = _create(dms, other_name, "other.example.com")
    other_arn = other["DataProviderArn"]
    ctx.on_cleanup(_teardown(
        lambda a=other_arn: dms.delete_data_provider(DataProviderIdentifier=a), _NOT_FOUND))
    assert arn_shape.match(other_arn), f"CreateDataProvider returned an ARN shaped {other_arn[:40]!r}..."

    # Legal neighbour: a rename to a free name, with one setting changed and the rest merged.
    modified = dms.modify_data_provider(
        DataProviderIdentifier=first_arn,
        DataProviderName=renamed,
        Description="renamed-once",
        ExactSettings=False,
        Settings={"PostgreSqlSettings": {"Port": 5433}},
    )["DataProvider"]
    assert modified["DataProviderArn"] == first_arn, "ModifyDataProvider changed the provider's ARN"
    assert modified["DataProviderName"] == renamed, (
        f"ModifyDataProvider answered name {modified['DataProviderName']!r}")

    after = _poll(dms, first_arn, renamed, 5433, budget)
    pg = after["Settings"]["PostgreSqlSettings"]
    assert (pg.get("ServerName"), pg.get("DatabaseName")) == ("first.example.com", "orders"), (
        f"settings not named in the modify were not kept: {pg!r}")
    assert after["Description"] == "renamed-once", f"Description read back as {after.get('Description')!r}"
    assert _read(dms, renamed)["DataProviderArn"] == first_arn, "the new name resolves to another provider"

    got = _refusal(lambda: dms.modify_data_provider(
        DataProviderIdentifier=first_arn, DataProviderName=other_name, Description="taken-name"))
    assert got == ("InvalidParameterValueException",
                   f"A data provider with the identifier {other_name} already exists. "
                   "Enter a different identifier."), f"a rename to a taken name gave {got!r}"

    kept = _read(dms, first_arn)
    assert kept["DataProviderName"] == renamed, (
        f"the refused rename still changed the name to {kept['DataProviderName']!r}")
    assert kept["Description"] == "renamed-once", (
        f"the refused rename still changed the description to {kept.get('Description')!r}")
    holder = _read(dms, other_name)
    assert holder["DataProviderArn"] == other_arn, "the taken name moved to the refused provider"
    assert holder["Settings"]["PostgreSqlSettings"]["ServerName"] == "other.example.com", (
        f"the name holder's settings changed: {holder['Settings']!r}")

    # Free the taken name by renaming its holder, then repeat the identical rename.
    freed = dms.modify_data_provider(DataProviderIdentifier=other_arn, DataProviderName=moved)
    assert freed["DataProvider"]["DataProviderName"] == moved, (
        f"renaming the holder answered name {freed['DataProvider']['DataProviderName']!r}")
    _poll(dms, other_arn, moved, 5432, budget)

    retried = dms.modify_data_provider(
        DataProviderIdentifier=first_arn, DataProviderName=other_name, Description="taken-name")
    assert retried["DataProvider"]["DataProviderArn"] == first_arn, (
        "the repeated rename answered another provider's ARN")
    final = _poll(dms, first_arn, other_name, 5433, budget)
    assert final["Description"] == "taken-name", (
        f"the repeated rename left Description {final.get('Description')!r}")
    assert _read(dms, other_name)["DataProviderArn"] == first_arn, (
        "the freed name does not resolve to the provider renamed onto it")
    assert _read(dms, moved)["DataProviderArn"] == other_arn, (
        "the former holder does not resolve under the name it was moved to")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
