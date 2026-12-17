"""malformed-sharing-policy-rejected-and-prior-policy-kept."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "malformed-sharing-policy-rejected-and-prior-policy-kept"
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


def _product(ctx, ap, suffix: str) -> tuple:
    """Create a product, register its delete, and return (id, arn) once both are shape-checked."""
    made = ap.create_product(displayName=ctx.unique_name(f"sim2real-badpol-{suffix}-"),
                             tags={"sim2real": CHECK})
    pid = made["productId"]
    ctx.on_cleanup(_teardown(lambda: ap.delete_product(productId=pid), "ResourceNotFoundException"))
    assert _ID.match(pid), f"productId {pid!r} does not match ^[a-z0-9]{{10,30}}$"
    arn = made["productArn"]
    assert re.match(rf"^arn:aws[a-z-]*:apiportal:{re.escape(ctx.region)}:{ctx.account}:products/{pid}$",
                    arn), f"productArn has an unexpected shape: {arn.rsplit(':', 1)[-1]!r}"
    return pid, arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutProductSharingPolicy refuses a document that is not JSON with BadRequestException,
    storing nothing on a product without a policy and keeping the prior one on a product with one.
    """
    ap = ctx.client("apiportal")
    held_id, held_arn = _product(ctx, ap, "held")
    bare_id, bare_arn = _product(ctx, ap, "bare")

    held_doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "apiportal:GetProduct", "Resource": held_arn}]}
    ap.put_product_sharing_policy(productId=held_id, policyDocument=json.dumps(held_doc))
    assert json.loads(ap.get_product_sharing_policy(productId=held_id)["policyDocument"]) == held_doc, (
        "the control policy did not read back as written"
    )

    broken = json.dumps(held_doc)[:-2]
    got = _refusal(lambda: ap.put_product_sharing_policy(productId=held_id, policyDocument=broken))
    assert got == ("BadRequestException", "Sharing policy is invalid"), (
        f"a truncated document over an existing policy answered {got!r}"
    )
    kept = json.loads(ap.get_product_sharing_policy(productId=held_id)["policyDocument"])
    assert kept == held_doc, f"the refused put changed the stored policy to {kept!r}"

    got = _refusal(lambda: ap.put_product_sharing_policy(productId=bare_id, policyDocument=broken))
    assert got == ("BadRequestException", "Sharing policy is invalid"), (
        f"a truncated document on a product without a policy answered {got!r}"
    )
    got = _refusal(lambda: ap.get_product_sharing_policy(productId=bare_id))
    assert got == ("ResourceNotFoundException", "Sharing policy does not exist"), (
        f"after the refused put the policy read answered {got!r}"
    )

    bare_doc = dict(held_doc, Statement=[dict(held_doc["Statement"][0], Resource=bare_arn)])
    ap.put_product_sharing_policy(productId=bare_id, policyDocument=json.dumps(bare_doc))
    stored = json.loads(ap.get_product_sharing_policy(productId=bare_id)["policyDocument"])
    assert stored == bare_doc, f"the well-formed put stored {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
