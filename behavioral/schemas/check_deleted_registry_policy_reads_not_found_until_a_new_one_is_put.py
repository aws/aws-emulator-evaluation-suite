"""deleted-registry-policy-reads-not-found-until-a-new-one-is-put."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-registry-policy-reads-not-found-until-a-new-one-is-put"
GROUP = "state"
SERVICES = ["schemas"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {out!r}")


_REVISION = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _policy(registry_arn: str, account: str, sid: str) -> str:
    """A policy letting this account read the registry, told apart by its statement id."""
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": sid,
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                    "Action": "schemas:DescribeRegistry",
                    "Resource": registry_arn,
                }
            ],
        }
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After DeleteResourcePolicy, GetResourcePolicy and a repeat delete answer NotFoundException
    while the registry itself stays; a later put without a RevisionId attaches a new policy.
    """
    schemas = ctx.client("schemas")
    registry = ctx.unique_name("sim2real-polgone-")

    registry_arn = schemas.create_registry(
        RegistryName=registry, Description="policy holder", Tags={"sim2real": CHECK}
    )["RegistryArn"]
    ctx.on_cleanup(
        _teardown(lambda: schemas.delete_registry(RegistryName=registry), "NotFoundException")
    )

    first = schemas.put_resource_policy(
        RegistryName=registry, Policy=_policy(registry_arn, ctx.account, "FirstGrant")
    )
    ctx.on_cleanup(
        _teardown(lambda: schemas.delete_resource_policy(RegistryName=registry), "NotFoundException")
    )
    assert re.fullmatch(_REVISION, first["RevisionId"]), (
        f"PutResourcePolicy returned a RevisionId of unexpected form: {first['RevisionId']!r}"
    )
    attached = schemas.get_resource_policy(RegistryName=registry)
    assert attached["RevisionId"] == first["RevisionId"], (
        f"GetResourcePolicy revision {attached['RevisionId']!r} is not the put's {first['RevisionId']!r}"
    )

    schemas.delete_resource_policy(RegistryName=registry)
    gone = ("NotFoundException", f"Policy for registry with name '{registry}' does not exist.")

    left = ctx.time_left()
    budget = 90.0 if left is None else max(10.0, min(90.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        try:
            schemas.get_resource_policy(RegistryName=registry)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"GetResourcePolicy still served the deleted policy after {budget}s")
        time.sleep(2)

    read = _refusal(lambda: schemas.get_resource_policy(RegistryName=registry))
    assert read == gone, f"GetResourcePolicy after the delete gave {read!r}"
    again = _refusal(lambda: schemas.delete_resource_policy(RegistryName=registry))
    assert again == gone, f"a second DeleteResourcePolicy gave {again!r}"

    still = schemas.describe_registry(RegistryName=registry)
    assert (still["RegistryName"], still["Description"]) == (registry, "policy holder"), (
        f"the registry changed when its policy was deleted: {still!r}"
    )

    second = schemas.put_resource_policy(
        RegistryName=registry, Policy=_policy(registry_arn, ctx.account, "SecondGrant")
    )
    assert re.fullmatch(_REVISION, second["RevisionId"]), (
        f"the new PutResourcePolicy returned a RevisionId of unexpected form: {second['RevisionId']!r}"
    )
    assert second["RevisionId"] != first["RevisionId"], (
        "the new policy carries the deleted policy's RevisionId"
    )
    deadline = time.monotonic() + budget
    while True:
        try:
            now = schemas.get_resource_policy(RegistryName=registry)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the new policy was not readable within {budget}s")
        time.sleep(2)
    sids = [s["Sid"] for s in json.loads(now["Policy"])["Statement"]]
    assert (now["RevisionId"], sids) == (second["RevisionId"], ["SecondGrant"]), (
        f"GetResourcePolicy after the new put returned revision {now['RevisionId']!r}, sids {sids!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
