"""untag-resource-on-deleted-domain-list-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-on-deleted-domain-list-rejected"
GROUP = "tagging"
SERVICES = ["route53resolver"]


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it answered {answer!r}")


def _tag_map(r53r, arn: str) -> dict:
    out = {}
    token = None
    while True:
        kwargs = {"ResourceArn": arn}
        if token:
            kwargs["NextToken"] = token
        page = r53r.list_tags_for_resource(**kwargs)
        out.update({t["Key"]: t["Value"] for t in page["Tags"]})
        token = page.get("NextToken")
        if not token:
            return out


def _until(read, done, *, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(1.0)


def _gone(r53r, list_id: str) -> bool:
    try:
        r53r.get_firewall_domain_list(FirewallDomainListId=list_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource removes only the named key from a live domain list, and once the list is
    deleted the same UntagResource on its ARN is refused with ResourceNotFoundException.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_UntagResource.html
    """
    r53r = ctx.client("route53resolver")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    wait_s = max(20.0, min(120.0, left / 3))

    created = r53r.create_firewall_domain_list(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-r53r-untag"),
        Tags=[
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "stage", "Value": "transient"},
            {"Key": "owner-team", "Value": "dns"},
        ],
    )["FirewallDomainList"]
    list_id = created["Id"]
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", list_id), f"domain list id form: {list_id!r}"
    ctx.on_cleanup(
        _teardown(
            lambda i=list_id: r53r.delete_firewall_domain_list(FirewallDomainListId=i),
            "ResourceNotFoundException",
        )
    )
    arn = created["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:route53resolver:{re.escape(ctx.region)}:{ctx.account}:"
        rf"firewall-domain-list/{re.escape(list_id)}",
        arn,
    ), f"domain list ARN has an unexpected form: {arn!r}"

    r53r.untag_resource(ResourceArn=arn, TagKeys=["stage"])
    remaining = _until(
        lambda: _tag_map(r53r, arn),
        lambda m: "stage" not in m,
        what="tag key 'stage' removed",
        budget_s=wait_s,
    )
    assert remaining == {"sim2real": CHECK, "owner-team": "dns"}, (
        f"after untagging 'stage' the list carries {remaining!r}"
    )

    r53r.delete_firewall_domain_list(FirewallDomainListId=list_id)
    _until(lambda: _gone(r53r, list_id), bool, what="domain list deletion", budget_s=wait_s)

    gone_message = f'[RSLVR-02025] Can’t find the resource with ID "{list_id}".'
    code, message = _refusal(lambda: r53r.untag_resource(ResourceArn=arn, TagKeys=["owner-team"]))
    assert (code, message) == ("ResourceNotFoundException", gone_message), (
        f"UntagResource on the deleted list's ARN answered {(code, message)!r}"
    )

    code, message = _refusal(lambda: r53r.list_tags_for_resource(ResourceArn=arn))
    assert (code, message) == ("ResourceNotFoundException", gone_message), (
        f"ListTagsForResource on the deleted list's ARN answered {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
