"""sharing-policy-document-size-limit-rejected."""
from __future__ import annotations

import json
import re

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'sharing-policy-document-size-limit-rejected'
GROUP = 'validation'
SERVICES = ['apiportal']

_LIMIT = 307200


def _policy_of_length(account: str, product_arn: str, length: int) -> str:
    """A grant of GetProduct to the caller's own account, padded with JSON whitespace to ``length``."""
    body = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "apiportal:GetProduct",
            "Resource": product_arn,
        }],
    })
    pad = length - len(body)
    assert pad >= 0, f"the policy is already {len(body)} characters, over {length}"
    return body[:-1] + " " * pad + "}"


def _squeeze(text: str) -> str:
    """``text`` with each run of padding spaces shown as its length, so a message stays readable."""
    return re.sub(r" {20,}", lambda m: f"<{len(m.group())} spaces>", text)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A product sharing policy of 307,201 characters or of none is refused and stores nothing, while
    one of exactly 307,200 characters is accepted and read back as its compact JSON form.
    """
    portal = ctx.client("apiportal")
    raw = ctx.client("apiportal", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-behav-apiportal-")

    product = portal.create_product(
        displayName=name, description="sharing policy bounds", tags={"sim2real": name}
    )
    product_id = product["productId"]
    ctx.on_cleanup(_teardown(lambda pid=product_id: portal.delete_product(productId=pid),
                             "ResourceNotFoundException"))
    assert product_id.isalnum() and product_id.islower() and 10 <= len(product_id) <= 30, (
        f"CreateProduct returned a {len(product_id)}-character productId, not 10-30 lowercase "
        f"alphanumerics"
    )
    expected_arn = f"arn:aws:apiportal:{ctx.region}:{ctx.account}:products/{product_id}"
    assert product["productArn"] == expected_arn, (
        f"CreateProduct returned productArn of shape {product['productArn'].split(':')[:5]!r}, "
        f"not the product ARN in this account and Region"
    )
    ctx.on_cleanup(_teardown(lambda pid=product_id: portal.delete_product_sharing_policy(productId=pid),
                             "ResourceNotFoundException"))

    over = _policy_of_length(ctx.account, expected_arn, _LIMIT + 1)
    code, msg = _refusal(lambda: portal.put_product_sharing_policy(productId=product_id,
                                                                    policyDocument=over))
    assert code == "BadRequestException", f"a {_LIMIT + 1}-character policy was refused with {code!r}"
    prefix = "1 validation error detected: Value '"
    suffix = (
        f"' at 'policyDocument' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}"
    )
    assert msg.startswith(prefix) and msg.endswith(suffix), (
        f"a {_LIMIT + 1}-character policy was refused with a {len(msg)}-character message "
        f"{_squeeze(msg.replace(ctx.account, '<account>'))[:600]!r}, not the length-constraint "
        f"message echoing the document"
    )

    code, msg = _refusal(lambda: raw.put_product_sharing_policy(productId=product_id,
                                                                 policyDocument=""))
    assert code == "BadRequestException", f"an empty policy was refused with {code!r}"
    assert msg == (
        "1 validation error detected: Value '' at 'policyDocument' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1"
    ), f"an empty policy was refused with message {msg!r}"

    code, msg = _refusal(lambda: portal.get_product_sharing_policy(productId=product_id))
    assert code == "ResourceNotFoundException", (
        f"after two refused puts, reading the sharing policy gave {code!r}, not ResourceNotFoundException"
    )
    assert msg == "Sharing policy does not exist", f"reading the absent sharing policy gave message {msg!r}"

    at_limit = _policy_of_length(ctx.account, expected_arn, _LIMIT)
    portal.put_product_sharing_policy(productId=product_id, policyDocument=at_limit)
    stored = portal.get_product_sharing_policy(productId=product_id)
    assert stored["productId"] == product_id, (
        f"the stored policy names a {len(stored['productId'])}-character productId, not the product's own"
    )
    doc = stored["policyDocument"]
    compact = json.dumps(json.loads(at_limit), separators=(",", ":"))
    assert doc == compact, (
        f"the stored policy is {len(doc)} characters, not the {len(compact)}-character compact form "
        f"of the {len(at_limit)} put: {_squeeze(doc.replace(ctx.account, '<account>'))[:400]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
