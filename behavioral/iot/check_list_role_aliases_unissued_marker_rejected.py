"""list-role-aliases-unissued-marker-rejected."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-role-aliases-unissued-marker-rejected"
GROUP = "pagination"
SERVICES = ["iot"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "credentials.iot.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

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
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _full_walk(iot) -> list[str]:
    """Every alias the account lists, in the order an ascending one-item-per-page walk returns."""
    order: list[str] = []
    kwargs: dict = {"pageSize": 1, "ascendingOrder": True}
    for _ in range(500):
        page = iot.list_role_aliases(**kwargs)
        order.extend(page["roleAliases"])
        marker = page.get("nextMarker")
        if not marker:
            return order
        kwargs["marker"] = marker
    raise AssertionError(f"the walk had not ended after 500 pages: {len(order)} aliases so far")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListRoleAliases follows a marker it issued to the next page, and refuses a well-formed
    marker it never issued instead of answering with some page of the listing.
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-ramark-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    stem = ctx.unique_name("sim2real-ramark-")
    names = [f"{stem}-a", f"{stem}-b"]
    for alias in names:
        iot.create_role_alias(
            roleAlias=alias, roleArn=role_arn, tags=[{"Key": "sim2real", "Value": CHECK}]
        )
        ctx.on_cleanup(
            _teardown(lambda a=alias: iot.delete_role_alias(roleAlias=a), "ResourceNotFoundException")
        )

    own = set(names)
    deadline = time.monotonic() + 60
    while True:
        order = _full_walk(iot)
        if own <= set(order) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert own <= set(order), f"a full walk never listed both own aliases: {order!r}"

    first = iot.list_role_aliases(pageSize=1, ascendingOrder=True)
    assert first["roleAliases"] == order[:1], (
        f"the first page held {first['roleAliases']!r}, expected the walk's first {order[:1]!r}"
    )
    issued = first.get("nextMarker")
    assert issued, f"a one-item page over at least two aliases carried no nextMarker: {first!r}"
    following = iot.list_role_aliases(pageSize=1, ascendingOrder=True, marker=issued)
    assert following["roleAliases"] == order[1:2], (
        f"the issued marker led to {following['roleAliases']!r}, expected {order[1:2]!r}"
    )

    forged = base64.b64encode(f"{stem}-never-issued-marker".encode()).decode()
    got = _refusal(lambda: iot.list_role_aliases(pageSize=1, ascendingOrder=True, marker=forged))
    assert got == ("InvalidRequestException", "Invalid/Malformed marker passed for listRoleAliases"), (
        f"a marker the service never issued was answered with {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
