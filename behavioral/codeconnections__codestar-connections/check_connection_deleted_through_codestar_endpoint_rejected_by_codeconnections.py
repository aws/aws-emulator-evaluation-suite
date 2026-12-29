"""connection-deleted-through-codestar-endpoint-rejected-by-codeconnections."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connection-deleted-through-codestar-endpoint-rejected-by-codeconnections"
GROUP = "cross-service"
SERVICES = ["codeconnections", "codestar-connections"]

_NOT_FOUND = "ResourceNotFoundException"
_GONE = "No connection exists with the ARN"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled_gone(read, arn: str, attempts: int = 20) -> tuple[str, str]:
    """Repeat ``read`` until a deleted connection answers as never existing, past interim not-found."""
    interim = (_NOT_FOUND, f"Connection with ARN {arn} was not found")
    result = None
    delay = 1.0
    for _ in range(attempts):
        try:
            result = read()
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if got != interim:
                return got
            result = got
        time.sleep(delay)
        delay = min(delay * 1.5, 6.0)
    raise AssertionError(f"the deleted connection still answered {result!r} after {attempts} reads")


def _listed_names(client, provider: str) -> set[str]:
    names: set[str] = set()
    token = None
    while True:
        kwargs = {"ProviderTypeFilter": provider, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = client.list_connections(**kwargs)
        names.update(c["ConnectionName"] for c in page.get("Connections", []))
        token = page.get("NextToken")
        if not token:
            return names


def _until_listed(client, provider: str, name: str, budget_s: float = 60.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        names = _listed_names(client, provider)
        if name in names:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListConnections({provider!r}) never listed {name!r} within {budget_s}s; "
                f"it listed {len(names)} other connection(s)"
            )
        time.sleep(2)


def _arn_parts(arn: str) -> list[str]:
    parts = arn.split(":", 5)
    assert len(parts) == 6 and parts[0] == "arn", f"connection ARN has no six ARN fields: {arn!r}"
    return parts


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A connection made through either service namespace is the same resource through the other:
    each endpoint reads and lists the other's connection, codestar-connections reads back a tag
    codeconnections adds, and once one endpoint deletes it both refuse it as not found.
    """
    cc = ctx.client("codeconnections")
    cs = ctx.client("codestar-connections")
    tag_key = "sim2real"
    tag_value = CHECK[:40]

    name_new = ctx.unique_name("sim2real-ccn-")
    made_new = cc.create_connection(
        ProviderType="GitHub", ConnectionName=name_new,
        Tags=[{"Key": tag_key, "Value": tag_value}],
    )
    arn_new = made_new["ConnectionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn_new: cc.delete_connection(ConnectionArn=a), _NOT_FOUND))

    name_old = ctx.unique_name("sim2real-csn-")
    made_old = cs.create_connection(
        ProviderType="Bitbucket", ConnectionName=name_old,
        Tags=[{"Key": tag_key, "Value": tag_value}],
    )
    arn_old = made_old["ConnectionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn_old: cs.delete_connection(ConnectionArn=a), _NOT_FOUND))

    for arn in (arn_new, arn_old):
        parts = _arn_parts(arn)
        assert parts[3] == ctx.region and parts[4] == ctx.account, (
            f"connection ARN names region {parts[3]!r} and an account of length {len(parts[4])}, "
            f"expected this run's region {ctx.region!r} and account"
        )
        assert parts[5].startswith("connection/") and len(parts[5]) > len("connection/"), (
            f"connection ARN resource part is {parts[5]!r}, expected connection/<id>"
        )
    services = (_arn_parts(arn_new)[2], _arn_parts(arn_old)[2])
    assert services == ("codeconnections", "codestar-connections"), (
        f"connections created through codeconnections and codestar-connections carry ARN "
        f"services {services!r}; each endpoint names its own namespace"
    )

    seen_new = cs.get_connection(ConnectionArn=arn_new)["Connection"]
    assert (seen_new["ConnectionArn"], seen_new["ConnectionName"], seen_new["ProviderType"],
            seen_new["ConnectionStatus"], seen_new["OwnerAccountId"] == ctx.account) == (
        arn_new, name_new, "GitHub", "PENDING", True), (
        f"codestar-connections read the codeconnections connection as {seen_new!r}"
    )
    seen_old = cc.get_connection(ConnectionArn=arn_old)["Connection"]
    assert (seen_old["ConnectionArn"], seen_old["ConnectionName"], seen_old["ProviderType"],
            seen_old["ConnectionStatus"], seen_old["OwnerAccountId"] == ctx.account) == (
        arn_old, name_old, "Bitbucket", "PENDING", True), (
        f"codeconnections read the codestar-connections connection as {seen_old!r}"
    )

    _until_listed(cs, "GitHub", name_new)
    _until_listed(cc, "Bitbucket", name_old)

    cc.tag_resource(ResourceArn=arn_old, Tags=[{"Key": "sim2real-side", "Value": "codeconnections"}])
    want_tags = {tag_key: tag_value, "sim2real-side": "codeconnections"}
    deadline = time.monotonic() + 60.0
    while True:
        tags_old = {t["Key"]: t["Value"]
                    for t in cs.list_tags_for_resource(ResourceArn=arn_old)["Tags"]}
        if tags_old == want_tags or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert tags_old == want_tags, (
        f"codestar-connections lists tags {tags_old!r} on a connection codeconnections tagged"
    )

    cs.delete_connection(ConnectionArn=arn_old)

    got = _settled_gone(lambda: cc.get_connection(ConnectionArn=arn_old), arn_old)
    assert got == (_NOT_FOUND, _GONE), (
        f"codeconnections GetConnection of a connection deleted through codestar-connections "
        f"answered {got!r}"
    )
    got = _settled_gone(lambda: cs.get_connection(ConnectionArn=arn_old), arn_old)
    assert got == (_NOT_FOUND, _GONE), (
        f"codestar-connections GetConnection of its deleted connection answered {got!r}"
    )
    got = _settled_gone(lambda: cc.delete_connection(ConnectionArn=arn_old), arn_old)
    assert got == (_NOT_FOUND, _GONE), (
        f"codeconnections DeleteConnection of the deleted connection answered {got!r}"
    )

    still = cc.get_connection(ConnectionArn=arn_new)["Connection"]
    assert (still["ConnectionName"], still["ConnectionStatus"]) == (name_new, "PENDING"), (
        f"deleting one connection changed the other to {still!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
