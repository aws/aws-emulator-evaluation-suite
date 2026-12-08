"""deleted-data-provider-stops-resolving-and-frees-its-name."""
from __future__ import annotations

import datetime
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-data-provider-stops-resolving-and-frees-its-name"
GROUP = "data-providers"
SERVICES = ["dms"]

_ARN = r"arn:aws[a-z-]*:dms:[a-z0-9-]+:\d{12}:data-provider:[A-Za-z0-9-]+"


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _masked(message: str, value: str, token: str) -> str:
    """The message with the run's own ``value`` replaced by ``token``; it must name it."""
    assert value in message, f"the message does not name the run's resource: {message!r}"
    return message.replace(value, token)


def _drop(dms, ident: str) -> None:
    try:
        dms.delete_data_provider(DataProviderIdentifier=ident)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundFault":
            raise


def _describe(dms, ident: str) -> list[dict]:
    return dms.describe_data_providers(
        Filters=[{"Name": "data-provider-identifier", "Values": [ident]}]
    )["DataProviders"]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DeleteDataProvider returns the provider as configured; afterwards neither its name nor
    its ARN resolves, a second delete is refused, and the name can be used again.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_DeleteDataProvider.html
    Reference: https://docs.aws.amazon.com/dms/latest/userguide/data-providers-create.html
    """
    dms = ctx.client("dms")
    started = datetime.datetime.now(datetime.timezone.utc)
    name = ctx.unique_name("sim2real-dp-")
    settings = {
        "PostgreSqlSettings": {
            "ServerName": "inventory-db.example.net",
            "Port": 5433,
            "DatabaseName": "inventory",
        }
    }
    created = dms.create_data_provider(
        DataProviderName=name,
        Description="inventory-source",
        Engine="postgres",
        Settings=settings,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DataProvider"]
    arn = created["DataProviderArn"]
    ctx.on_cleanup(lambda a=arn: _drop(dms, a))
    assert re.fullmatch(_ARN, arn), f"CreateDataProvider returned an ARN of unexpected shape: {arn!r}"
    born = created.get("DataProviderCreationTime")
    skew = datetime.timedelta(minutes=5)
    assert isinstance(born, datetime.datetime) and (
        started - skew <= born <= datetime.datetime.now(datetime.timezone.utc) + skew
    ), f"CreateDataProvider reported creation time {born!r}, outside this run"

    listed = _describe(dms, arn)
    assert [p["DataProviderName"] for p in listed] == [name], (
        f"a describe by ARN returned {[p.get('DataProviderName') for p in listed]!r}"
    )

    deleted = dms.delete_data_provider(DataProviderIdentifier=name)["DataProvider"]
    assert deleted.get("DataProviderArn") == arn, "DeleteDataProvider returned another ARN"
    assert deleted.get("DataProviderName") == name, (
        f"DeleteDataProvider returned name {deleted.get('DataProviderName')!r}"
    )
    assert deleted.get("Engine") == "postgres", f"Engine was {deleted.get('Engine')!r}"
    assert deleted.get("Description") == "inventory-source", (
        f"Description was {deleted.get('Description')!r}"
    )
    pg = deleted.get("Settings", {}).get("PostgreSqlSettings", {})
    echoed = {k: pg.get(k) for k in ("ServerName", "Port", "DatabaseName")}
    assert echoed == settings["PostgreSqlSettings"], f"Settings came back as {pg!r}"
    assert deleted.get("DataProviderCreationTime") == born, (
        f"DeleteDataProvider reported creation time {deleted.get('DataProviderCreationTime')!r}, "
        f"not the {born!r} CreateDataProvider returned"
    )

    gone = "DMS can't find Data Providers that match the provided filters. Change the filter values, and try again."
    for ident, label in ((name, "name"), (arn, "ARN")):
        code, message = _error(lambda i=ident: _describe(dms, i))
        assert code == "ResourceNotFoundFault", f"describe by {label} after delete gave {code!r}"
        assert message == gone, f"describe by {label} after delete said {message!r}"

    code, message = _error(lambda: dms.delete_data_provider(DataProviderIdentifier=name))
    assert (code, _masked(message, name, "<name>")) == (
        "ResourceNotFoundFault",
        "DMS can't find the <name> data provider. Check that it exists in your AWS Region "
        "or choose another data provider.",
    ), f"a second delete gave {code!r}: {message!r}"

    again = dms.create_data_provider(
        DataProviderName=name,
        Engine="postgres",
        Settings=settings,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DataProvider"]
    again_arn = again["DataProviderArn"]
    ctx.on_cleanup(lambda a=again_arn: _drop(dms, a))
    assert re.fullmatch(_ARN, again_arn), f"re-create returned an ARN of shape {again_arn!r}"
    assert [p["DataProviderArn"] for p in _describe(dms, name)] == [again_arn], (
        "the reused name does not resolve to the new data provider"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
