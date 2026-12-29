"""list-templates-small-pages-join-to-the-full-listing."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-templates-small-pages-join-to-the-full-listing"
GROUP = "pagination"
SERVICES = ["network-security-manager"]

PAGE_SIZE = 2
OWN_TEMPLATES = 3


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(nsm, ctx, **size) -> list:
    """Every page of ListTemplates, as a list of lists of template ids, until no nextToken."""
    pages, token = [], None
    while True:
        args = dict(size, **({"nextToken": token} if token else {}))
        answer = nsm.list_templates(**args)
        pages.append([t["templateId"] for t in answer["templates"]])
        token = answer.get("nextToken")
        if not token:
            return pages
        if (ctx.time_left() or 900.0) < 40:
            raise AssertionError(f"ran out of time after {len(pages)} ListTemplates pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTemplates paged two at a time returns pages of at most two whose concatenation holds
    each of the caller's templates exactly once, so following nextToken to its end is complete.

    Reference: https://docs.aws.amazon.com/network-security-manager/latest/APIReference/API_ListTemplates.html
    """
    nsm = ctx.client("network-security-manager")
    rule = nsm.create_rule(
        ruleName=ctx.unique_name("sim2real-behav-nsm-pgrule-"),
        firewallType="WAF",
        ruleType="CONFIGURATION",
        configuration={"DefaultAction": {"Allow": {}}},
        isPublished=True,
    )
    ctx.on_cleanup(
        _teardown(
            lambda a=rule["ruleArn"]: nsm.delete_rule(ruleIdentifier=a), "ResourceNotFoundException"
        )
    )

    own = set()
    for n in range(OWN_TEMPLATES):
        made = nsm.create_template(
            templateName=ctx.unique_name(f"sim2real-behav-nsm-pg{n}-"),
            firewallType="WAF",
            associatedRuleList=[{"ruleIdentifier": rule["ruleArn"]}],
            isPublished=True,
        )
        ctx.on_cleanup(
            _teardown(
                lambda a=made["templateArn"]: nsm.delete_template(templateIdentifier=a),
                "ResourceNotFoundException",
            )
        )
        assert re.fullmatch(r"[a-z0-9]{1,64}", made["templateId"]), (
            f"templateId {made['templateId']!r} does not match [a-z0-9]{{1,64}}"
        )
        own.add(made["templateId"])

    # A new template may be listed late: wait until a default-sized listing holds all three.
    deadline = time.monotonic() + min(120.0, max(10.0, (ctx.time_left() or 900.0) - 90))
    full = [i for page in _walk(nsm, ctx) for i in page]
    while not own <= set(full):
        if time.monotonic() > deadline:
            raise AssertionError(f"ListTemplates listed {len(own & set(full))} of the 3 templates")
        time.sleep(2)
        full = [i for page in _walk(nsm, ctx) for i in page]

    pages = _walk(nsm, ctx, maxResults=PAGE_SIZE)
    sizes = [len(p) for p in pages]
    assert all(s <= PAGE_SIZE for s in sizes), f"maxResults={PAGE_SIZE} gave page sizes {sizes!r}"
    joined = [i for page in pages for i in page]
    own_hits = [i for i in joined if i in own]
    assert sorted(own_hits) == sorted(own), (
        f"the small pages held the caller's templates {len(own_hits)} times over "
        f"{len(set(own_hits))} distinct ids, expected each of the 3 exactly once"
    )
    assert len(pages) >= 2, f"3 templates arrived in {len(pages)} page(s) of at most {PAGE_SIZE}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
