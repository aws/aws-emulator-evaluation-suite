"""sharing-policy-invalid-document-rejected-keeps-replaced-policy."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sharing-policy-invalid-document-rejected-keeps-replaced-policy"
GROUP = "sharing-policy"
SERVICES = ["apiportal"]


def _left(ctx, default_s: float) -> float:
    """The check's time left in seconds, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _tags_until(ctx, ap, arn: str, want: dict) -> dict:
    """Poll ListTagsForResource on ``arn`` until it returns exactly ``want``; raise on timeout."""
    deadline = time.monotonic() + max(15.0, min(60.0, _left(ctx, 300.0) - 30.0))
    while True:
        got = ap.list_tags_for_resource(resourceArn=arn).get("tags", {})
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"tags never became {want!r}; last read {got!r}")
        time.sleep(1.0)


def _policy(account: str, product_arn: str, actions) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": actions,
                "Resource": product_arn,
            }
        ],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A product's sharing policy is replaced by each valid put, and a malformed document is refused
    while the replaced policy and the policy's own tags, kept apart from the product's, stay intact.

    Reference: https://docs.aws.amazon.com/boto3/latest/reference/services/apiportal/client/put_product_sharing_policy.html
    """
    ap = ctx.client("apiportal")
    account = ctx.client("sts").get_caller_identity()["Account"]
    name = ctx.unique_name("sim2real-share-")
    product_tags = {"sim2real": name}

    made = ap.create_product(displayName=name, description="sharing policy subject", tags=product_tags)
    product_id = made["productId"]
    ctx.on_cleanup(
        _teardown(lambda pid=product_id: ap.delete_product(productId=pid), "ResourceNotFoundException")
    )
    product_arn = made["productArn"]
    arn_shape = rf"^arn:aws[a-z-]*:apiportal:{re.escape(ctx.region)}:{account}:products/{product_id}$"
    assert re.match(arn_shape, product_arn), (
        f"productArn has shape {product_arn.split(':')[:5]!r}, not this region and account's product"
    )
    policy_arn = f"{product_arn}/sharingpolicy"

    code_msg = _refusal(lambda: ap.get_product_sharing_policy(productId=product_id))
    assert code_msg == ("ResourceNotFoundException", "Sharing policy does not exist"), (
        f"a new product's sharing policy read gave {code_msg!r}"
    )

    first = _policy(account, product_arn, "apiportal:GetProduct")
    ap.put_product_sharing_policy(
        productId=product_id, policyDocument=json.dumps(first), tags={"tier": "gold"}
    )
    ctx.on_cleanup(
        _teardown(
            lambda pid=product_id: ap.delete_product_sharing_policy(productId=pid),
            "ResourceNotFoundException",
        )
    )
    read = ap.get_product_sharing_policy(productId=product_id)
    assert read["productId"] == product_id, "GetProductSharingPolicy named a different product"
    assert json.loads(read["policyDocument"]) == first, (
        f"stored policy statements {json.loads(read['policyDocument']).get('Statement')!r} differ from the put"
    )
    assert read.get("tags") == {"tier": "gold"}, f"policy tags read back as {read.get('tags')!r}"

    second = _policy(account, product_arn, ["apiportal:GetProduct", "apiportal:ListProductPages"])
    ap.put_product_sharing_policy(
        productId=product_id, policyDocument=json.dumps(second), tags={"tier": "gold"}
    )
    replaced = json.loads(ap.get_product_sharing_policy(productId=product_id)["policyDocument"])
    assert replaced == second, f"a second put left the policy actions as {replaced['Statement'][0].get('Action')!r}"

    code_msg = _refusal(
        lambda: ap.put_product_sharing_policy(productId=product_id, policyDocument="{not json")
    )
    assert code_msg == ("BadRequestException", "Sharing policy is invalid"), (
        f"a malformed policy document gave {code_msg!r}"
    )
    kept = json.loads(ap.get_product_sharing_policy(productId=product_id)["policyDocument"])
    assert kept == second, f"the refused put changed the stored policy actions to {kept['Statement'][0].get('Action')!r}"

    ap.tag_resource(resourceArn=policy_arn, tags={"stage": "blue"})
    _tags_until(ctx, ap, policy_arn, {"tier": "gold", "stage": "blue"})
    ap.untag_resource(resourceArn=policy_arn, tagKeys=["tier"])
    _tags_until(ctx, ap, policy_arn, {"stage": "blue"})
    product_view = ap.list_tags_for_resource(resourceArn=product_arn).get("tags", {})
    assert product_view == product_tags, (
        f"the product's tags became {sorted(product_view)!r} after tagging only its sharing policy"
    )

    ap.delete_product_sharing_policy(productId=product_id)
    code_msg = _refusal(lambda: ap.get_product_sharing_policy(productId=product_id))
    assert code_msg == ("ResourceNotFoundException", "Sharing policy does not exist"), (
        f"reading the deleted sharing policy gave {code_msg!r}"
    )
    still = ap.get_product(productId=product_id)
    assert still["productId"] == product_id and still.get("tags") == product_tags, (
        f"deleting the sharing policy changed the product: tags {still.get('tags')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
