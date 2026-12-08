"""list-cidr-collections-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-cidr-collections-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["route53"]

_COLLECTION_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str, int]:
    """The (code, message, HTTP status) ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(
        f"expected a refusal, but the call listed {len(result.get('CidrCollections', []))} collection(s)"
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListCidrCollections refuses a NextToken it never issued with InvalidInput (HTTP 400), while
    each NextToken it issued continues the listing to the created collections.
    """
    r53 = ctx.client("route53")

    own: set[str] = set()
    for _ in range(2):
        name = ctx.unique_name("sim2real-tkcc-")
        coll_id = r53.create_cidr_collection(Name=name, CallerReference=name)["Collection"]["Id"]
        ctx.on_cleanup(_teardown(lambda cid=coll_id: r53.delete_cidr_collection(Id=cid), "NoSuchCidrCollectionException"))
        assert _COLLECTION_ID.match(coll_id), f"collection id has an unexpected shape: {coll_id!r}"
        own.add(coll_id)

    never_issued = ctx.unique_name("sim2real-token-")
    refusal = _refused(lambda: r53.list_cidr_collections(MaxResults="1", NextToken=never_issued))
    assert refusal == ("InvalidInput", "", 400), f"an unissued NextToken was refused with {refusal!r}"

    # Issued tokens carry the listing on; poll until both created collections are reached.
    deadline = time.monotonic() + 60
    while True:
        seen: list[str] = []
        token = None
        while True:
            kwargs = {"MaxResults": "1"}
            if token is not None:
                kwargs["NextToken"] = token
            page = r53.list_cidr_collections(**kwargs)
            seen.extend(c["Id"] for c in page["CidrCollections"])
            token = page.get("NextToken")
            if not token:
                break
        if own <= set(seen) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert own <= set(seen), f"issued tokens reached {len(own & set(seen))} of the 2 created collections"
    assert len(seen) == len(set(seen)), "a collection appeared on two pages of the issued-token listing"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
