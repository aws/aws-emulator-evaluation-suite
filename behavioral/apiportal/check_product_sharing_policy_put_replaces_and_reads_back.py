"""product-sharing-policy-put-replaces-and-reads-back."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "product-sharing-policy-put-replaces-and-reads-back"
GROUP = "sharing-policy"
SERVICES = ["apiportal"]

_ID = re.compile(r"^[a-z0-9]{10,30}$")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _policy(account: str, product_arn: str, actions) -> dict:
    """A sharing policy that lets only the caller's own account run ``actions`` on the product."""
    return {"Version": "2012-10-17", "Statement": [{
        "Sid": "OwnAccountRead", "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": actions, "Resource": product_arn}]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetProductSharingPolicy returns the product id, the policy document and the tags that
    PutProductSharingPolicy set; a second put replaces the document, and a delete removes it.
    """
    ap = ctx.client("apiportal")
    name = ctx.unique_name("sim2real-share-prod-")
    made = ap.create_product(displayName=name, tags={"sim2real": CHECK})
    pid = made["productId"]
    ctx.on_cleanup(_teardown(lambda: ap.delete_product(productId=pid), "ResourceNotFoundException"))
    assert _ID.match(pid), f"productId {pid!r} does not match ^[a-z0-9]{{10,30}}$"
    arn = made["productArn"]
    assert re.match(rf"^arn:aws[a-z-]*:apiportal:{re.escape(ctx.region)}:{ctx.account}:products/{pid}$",
                    arn), f"productArn has an unexpected shape: {arn.rsplit(':', 1)[-1]!r}"

    got = _refusal(lambda: ap.get_product_sharing_policy(productId=pid))
    assert got == ("ResourceNotFoundException", "Sharing policy does not exist"), (
        f"a new product's sharing policy read answered {got!r}"
    )

    first = _policy(ctx.account, arn, "apiportal:GetProduct")
    policy_tags = {"sim2real": CHECK, "owner": "platform"}
    ap.put_product_sharing_policy(productId=pid, policyDocument=json.dumps(first, indent=2),
                                  tags=policy_tags)
    read = ap.get_product_sharing_policy(productId=pid)
    assert read["productId"] == pid, f"the policy read named productId {read['productId']!r}"
    assert json.loads(read["policyDocument"]) == first, (
        f"the policy document read back as {read['policyDocument']!r}"
    )
    assert read.get("tags") == policy_tags, f"the policy tags read back as {read.get('tags')!r}"

    second = _policy(ctx.account, arn, ["apiportal:GetProduct", "apiportal:ListProductPages"])
    ap.put_product_sharing_policy(productId=pid, policyDocument=json.dumps(second))
    read = ap.get_product_sharing_policy(productId=pid)
    assert json.loads(read["policyDocument"]) == second, (
        f"after a second put the document read back as {read['policyDocument']!r}"
    )

    ap.delete_product_sharing_policy(productId=pid)
    got = _refusal(lambda: ap.get_product_sharing_policy(productId=pid))
    assert got == ("ResourceNotFoundException", "Sharing policy does not exist"), (
        f"the sharing policy read after its delete answered {got!r}"
    )
    still = ap.get_product(productId=pid)
    assert still["displayName"] == name, (
        f"deleting the sharing policy changed the product: displayName {still['displayName']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
