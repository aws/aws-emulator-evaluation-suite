"""tag-resource-aws-prefixed-key-rejected-and-tags-unchanged."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-aws-prefixed-key-rejected-and-tags-unchanged"
GROUP = "tagging"
SERVICES = ["omics"]

_REFUSED = "Invalid tag key. Customers cannot set tag keys starting with aws: (case insensitive)"


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an acceptance raises, naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _tags_become(omics, arn: str, want: dict, budget_s: float = 60.0) -> dict:
    """Poll ListTagsForResource until it equals ``want``; a tag write may be read late."""
    deadline = time.monotonic() + budget_s
    while True:
        got = omics.list_tags_for_resource(resourceArn=arn)["tags"]
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"tags read {got!r} after {budget_s:.0f}s, expected {want!r}")
        time.sleep(2)


def _no_body(resp: dict, label: str) -> None:
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"{label} answered HTTP {status!r}, expected 204"
    members = sorted(k for k in resp if k != "ResponseMetadata")
    assert members == [], f"{label} returned members {members!r}, expected no response body"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource refuses a key starting with aws: in any case and leaves the tags as they were,
    while a successful TagResource answers 204 with no body and merges its keys into the set.
    """
    omics = ctx.client("omics")
    store = omics.create_reference_store(name=ctx.unique_name("sim2real-tagkey-"), tags={"sim2real": "tagkey"})
    store_id = store["id"]

    def drop() -> None:
        try:
            omics.delete_reference_store(id=store_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop)
    assert re.fullmatch(r"[0-9]{10,36}", store_id), f"reference store id {store_id!r}"
    arn = store["arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:omics:{re.escape(ctx.region)}:{ctx.account}:referenceStore/{store_id}",
                        arn), f"reference store ARN {arn!r}"
    _tags_become(omics, arn, {"sim2real": "tagkey"})

    _no_body(omics.tag_resource(resourceArn=arn, tags={"stage": "one", "team": "genomics"}), "TagResource")
    _tags_become(omics, arn, {"sim2real": "tagkey", "stage": "one", "team": "genomics"})
    _no_body(omics.tag_resource(resourceArn=arn, tags={"stage": "two"}), "the overwriting TagResource")
    settled = _tags_become(omics, arn, {"sim2real": "tagkey", "stage": "two", "team": "genomics"})

    for key in ("aws:stage", "AWS:Stage"):
        got = _refusal(lambda k=key: omics.tag_resource(resourceArn=arn, tags={k: "three"}))
        assert got == ("ValidationException", _REFUSED), f"tag key {key!r} got {got!r}"
    unchanged = omics.list_tags_for_resource(resourceArn=arn)["tags"]
    assert unchanged == settled, f"refused TagResource calls changed the tags to {unchanged!r}, expected {settled!r}"

    # the legal neighbour: aws without the colon is an ordinary key
    _no_body(omics.tag_resource(resourceArn=arn, tags={"aws-stage": "three"}), "TagResource with aws-stage")
    _tags_become(omics, arn, dict(settled, **{"aws-stage": "three"}))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
