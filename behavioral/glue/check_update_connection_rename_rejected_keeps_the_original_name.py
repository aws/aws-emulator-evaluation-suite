"""update-connection-rename-rejected-keeps-the-original-name."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-connection-rename-rejected-keeps-the-original-name"
GROUP = "connection"
SERVICES = ["glue"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_connection(glue, name: str):
    """Teardown deleting connection ``name``; only EntityNotFoundException means it is gone."""

    def undo() -> None:
        try:
            glue.delete_connection(ConnectionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return undo


def _jdbc_input(name: str, database: str) -> dict:
    return {
        "Name": name,
        "Description": "sim2real reporting replica",
        "ConnectionType": "JDBC",
        "ConnectionProperties": {
            "JDBC_CONNECTION_URL": f"jdbc:postgresql://replica.example.com:5432/{database}",
            "USERNAME": "report_reader",
            "PASSWORD": "example-only",
        },
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateConnection applies a new definition under the same name but refuses one that renames
    the connection, and the refused rename changes nothing: no new name, the old one keeps its URL.
    """
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real-conn-ren-")
    target = f"{name}-moved"

    glue.create_connection(ConnectionInput=_jdbc_input(name, "orders"))
    ctx.on_cleanup(_drop_connection(glue, name))
    ctx.on_cleanup(_drop_connection(glue, target))

    # The legal neighbour: the same name with a new URL is accepted and read back.
    glue.update_connection(Name=name, ConnectionInput=_jdbc_input(name, "orders_v2"))
    updated = glue.get_connection(Name=name, HidePassword=True)["Connection"]
    url = updated["ConnectionProperties"]["JDBC_CONNECTION_URL"]
    assert url == "jdbc:postgresql://replica.example.com:5432/orders_v2", (
        f"after an in-place update the connection URL read back as {url!r}"
    )

    refused = _refusal(
        lambda: glue.update_connection(Name=name, ConnectionInput=_jdbc_input(target, "orders_v3"))
    )
    assert refused == ("InvalidInputException", "Connection cannot be renamed"), (
        f"an UpdateConnection naming a different connection was answered {refused!r}"
    )

    kept = glue.get_connection(Name=name, HidePassword=True)["Connection"]
    assert kept["Name"] == name, f"the connection now reads back named {kept['Name']!r}"
    kept_url = kept["ConnectionProperties"]["JDBC_CONNECTION_URL"]
    assert kept_url == url, (
        f"the refused rename changed the URL to {kept_url!r}; expected it to stay {url!r}"
    )

    missing = _refusal(lambda: glue.get_connection(Name=target))
    assert missing == (
        "EntityNotFoundException",
        f"Connection with name {target} in account {ctx.account} is not found",
    ), f"reading the name the rename asked for gave {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
