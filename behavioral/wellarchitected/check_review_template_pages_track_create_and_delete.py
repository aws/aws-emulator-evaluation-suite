"""review-template-pages-track-create-and-delete."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "review-template-pages-track-create-and-delete"
GROUP = "review-templates"
SERVICES = ["wellarchitected"]


def _teardown(undo, *gone_codes):
    """Run undo(); only the resource's own not-found codes count as already deleted."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _refusal(fn):
    """(code, message) of the error fn() raises; a success is itself the failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _templated(refusal, **known):
    """The refusal with each run-specific value replaced by its {placeholder}, so the message is
    graded on its template; a value missing from the message leaves it unmasked and fails."""
    code, message = refusal
    for key, value in known.items():
        message = message.replace(value, "{" + key + "}")
    return code, message


def _walk(wa, deadline, enough=lambda seen: False):
    """Review template summaries one per page, following NextToken until it ends or enough(seen)
    holds; returns (seen, pages, exhausted) and raises once the deadline passes."""
    out, token, pages = {}, None, 0
    while True:
        kwargs = {"MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = wa.list_review_templates(**kwargs)
        pages += 1
        items = page["ReviewTemplates"]
        assert len(items) <= 1, f"a page of MaxResults 1 carried {len(items)} templates"
        for item in items:
            out[item["TemplateArn"]] = item
        token = page.get("NextToken")
        if not token:
            return out, pages, True
        if enough(out):
            return out, pages, False
        if time.monotonic() > deadline:
            raise AssertionError(f"the review template listing was still paging after {pages} pages")


def _until(ctx, probe, what):
    """Re-run probe(deadline) until it returns a truthy value, within the check's remaining time."""
    deadline = time.monotonic() + max(15.0, min(120.0, ctx.time_left() - 30.0))
    while True:
        got = probe(deadline)
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting until {what}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Paging ListReviewTemplates one summary at a time reaches each template the account creates,
    with its lenses, owner and update status, and stops returning one once it is deleted.
    """
    wa = ctx.client("wellarchitected")
    made = {}
    for label in ("kept", "dropped"):
        name = ctx.unique_name(f"sim2real-behav-watpl-{label}-")
        arn = wa.create_review_template(
            TemplateName=name,
            Description=f"review template {label}",
            Lenses=["wellarchitected"],
            ClientRequestToken=str(uuid.uuid4()),
            Tags={"sim2real": CHECK},
        )["TemplateArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: wa.delete_review_template(
                TemplateArn=a, ClientRequestToken=str(uuid.uuid4())),
            "ResourceNotFoundException",
        ))
        assert arn.startswith(f"arn:aws:wellarchitected:{ctx.region}:{ctx.account}:review-template/"), (
            f"CreateReviewTemplate returned an ARN of an unexpected shape: {arn!r}"
        )
        made[label] = (arn, name)

    def both_seen(seen):
        return all(a in seen for a, _ in made.values())

    listed, pages, _ = _until(
        ctx, lambda dl: (lambda r: r if both_seen(r[0]) else None)(_walk(wa, dl, both_seen)),
        "both templates appear in the paged listing",
    )
    assert pages >= 2, f"two templates fit on {pages} page(s) of MaxResults 1"
    for label, (arn, name) in made.items():
        summary = listed[arn]
        seen = (summary["TemplateName"], summary["Description"], summary["Lenses"],
                summary["Owner"], summary["UpdateStatus"])
        want = (name, f"review template {label}", ["wellarchitected"], ctx.account, "CURRENT")
        assert seen == want, f"the {label} template lists as {seen!r}, expected {want!r}"

    dropped_arn = made["dropped"][0]
    wa.delete_review_template(TemplateArn=dropped_arn, ClientRequestToken=str(uuid.uuid4()))
    after, _, _ = _until(
        ctx, lambda dl: (lambda r: r if dropped_arn not in r[0] else None)(_walk(wa, dl)),
        "the deleted template leaves the paged listing",
    )
    assert made["kept"][0] in after, "the template that was not deleted left the listing too"
    got = _templated(
        _refusal(lambda: wa.get_review_template(TemplateArn=dropped_arn)),
        arn=dropped_arn, account=ctx.account,
    )
    expected = (
        "ResourceNotFoundException",
        "[ResourceNotFound] No Review Template with ARN {arn} was found in account {account}.",
    )
    assert got == expected, f"reading the deleted template gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
