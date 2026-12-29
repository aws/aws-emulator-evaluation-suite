"""tag-resource-aws-prefixed-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-aws-prefixed-key-rejected"
GROUP = "validation"
SERVICES = ["resource-explorer-2"]


def _tolerant(delete, *not_found):
    """A cleanup that re-raises everything except the resource's own not-found codes."""

    def _do():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _do


def _poll(get, good, within_s, every_s=2.0):
    """get() until good(answer); raise quoting the answer when within_s runs out."""
    cutoff = time.monotonic() + within_s
    while True:
        answer = get()
        if good(answer):
            return answer
        if time.monotonic() >= cutoff:
            raise AssertionError(f"gave up after {within_s:.0f}s; answer was {answer!r}")
        time.sleep(every_s)


def _refused(call):
    """The (code, message) call() is refused with; raise if it is accepted."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, it was accepted: {reply!r}")


def _phase(rex):
    try:
        return rex.get_index()["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "UNSET"
        raise


def _index_on(ctx, rex):
    """An ACTIVE index for the Region; created and later deleted only when none exists."""
    if _phase(rex) in ("UNSET", "DELETED"):
        arn = rex.create_index(Tags={"sim2real": CHECK})["Arn"]

        def _off():
            _tolerant(lambda: rex.delete_index(Arn=arn), "ResourceNotFoundException")()
            _poll(lambda: _phase(rex), lambda p: p in ("UNSET", "DELETED"), 180.0)

        ctx.on_cleanup(_off)
    _poll(lambda: _phase(rex), lambda p: p == "ACTIVE", 180.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """TagResource refuses a tag key in the reserved aws: namespace with BadRequestException and
    adds none of the request's tags, while an ordinary key on the same view is accepted.
    """
    rex = ctx.client("resource-explorer-2")
    _index_on(ctx, rex)

    view_name = ctx.unique_name("sim2real-rextag-")
    view_arn = rex.create_view(
        ViewName=view_name,
        Tags={"sim2real": CHECK},
    )["View"]["ViewArn"]
    ctx.on_cleanup(_tolerant(lambda: rex.delete_view(ViewArn=view_arn), "ResourceNotFoundException"))
    view_shape = (
        rf"arn:[^:]+:resource-explorer-2:{re.escape(ctx.region)}:{ctx.account}:view/{re.escape(view_name)}/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    )
    assert re.fullmatch(view_shape, view_arn), f"expected CreateView to return the view's own ARN, got {view_arn!r}"

    rex.tag_resource(resourceArn=view_arn, Tags={"team": "billing"})
    after_ok = _poll(
        lambda: rex.list_tags_for_resource(resourceArn=view_arn)["Tags"], lambda t: "team" in t, 60.0
    )
    assert after_ok == {"sim2real": CHECK, "team": "billing"}, f"expected the ordinary key added, got {after_ok!r}"

    got = _refused(lambda: rex.tag_resource(
        resourceArn=view_arn, Tags={"aws:team": "billing", "stage": "beta"}
    ))
    expected = (
        "BadRequestException",
        "Invalid tag key. Customers cannot set tag keys starting with aws: (case insensitive)",
    )
    assert got == expected, f"expected {expected!r} for an aws: tag key, got {got!r}"

    after_refusal = rex.list_tags_for_resource(resourceArn=view_arn)["Tags"]
    assert after_refusal == {"sim2real": CHECK, "team": "billing"}, (
        f"expected the refused request to add neither tag, got {after_refusal!r}"
    )

    rex.tag_resource(resourceArn=view_arn, Tags={"stage": "beta"})
    final = _poll(
        lambda: rex.list_tags_for_resource(resourceArn=view_arn)["Tags"], lambda t: "stage" in t, 60.0
    )
    assert final == {"sim2real": CHECK, "team": "billing", "stage": "beta"}, (
        f"expected the ordinary key alone to be accepted after the refusal, got {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
