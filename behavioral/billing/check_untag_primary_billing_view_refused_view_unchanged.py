"""untag-primary-billing-view-refused-view-unchanged."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-primary-billing-view-refused-view-unchanged"
GROUP = "overly-permissive"
SERVICES = ["billing"]

_MANAGED = ("ValidationException", "Managed billing views cannot be tagged")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {sorted(result)!r}")


def _view(billing, arn: str) -> str:
    view = billing.get_billing_view(arn=arn)["billingView"]
    assert view["arn"] == arn, "GetBillingView answered for a different ARN than it was asked"
    return json.dumps(view, sort_keys=True, default=str)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The account's primary billing view, which AWS manages, refuses UntagResource and
    ListTagsForResource with a ValidationException while GetBillingView reads the same ARN,
    and the view GetBillingView returns is identical before and after the refused calls."""
    billing = ctx.client("billing")
    views = billing.list_billing_views(billingViewTypes=["PRIMARY"])["billingViews"]
    assert len(views) == 1, f"ListBillingViews filtered to PRIMARY returned {len(views)} views, expected 1"
    arn = views[0]["arn"]
    assert arn.endswith(":billingview/primary"), f"the primary view ARN has an unexpected shape ({len(arn)} chars)"

    # positive control: the ARN the refusals name is a live view
    before = _view(billing, arn)

    got = _refusal(lambda: billing.untag_resource(resourceArn=arn, resourceTagKeys=["example-key"]))
    assert got == _MANAGED, f"UntagResource on the primary view gave {got!r}"

    got = _refusal(lambda: billing.list_tags_for_resource(resourceArn=arn))
    assert got == _MANAGED, f"ListTagsForResource on the primary view gave {got!r}"

    after = _view(billing, arn)
    assert after == before, "GetBillingView read a different primary view after the refused UntagResource"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
