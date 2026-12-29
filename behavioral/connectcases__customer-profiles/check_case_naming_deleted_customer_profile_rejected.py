"""case-naming-deleted-customer-profile-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "case-naming-deleted-customer-profile-rejected"
GROUP = "case-customer-link"
SERVICES = ["connectcases", "customer-profiles"]

_GONE = "ResourceNotFoundException"
_PROFILE_ID = r"[a-f0-9]{32}"
_CASES_ID = r"[A-Za-z0-9\-._/:#=+]{1,500}"


def _teardown(undo, *not_found):
    """A cleanup that runs ``undo`` and treats only the resource's not-found codes as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _drop_cases_domain(cases, domain_id):
    """Delete the cases domain, waiting out the bounded conflicts its own teardown can raise."""
    for attempt in range(6):
        try:
            cases.delete_domain(domainId=domain_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == _GONE:
                return
            if code != "ConflictException" or attempt == 5:
                raise
        time.sleep(2.0 * 2**attempt)


def _titles_found(cases, domain_id, template_id, titles):
    """The subset of ``titles`` SearchCases returns in the domain, every page."""
    found, token = set(), None
    while True:
        kw = {"nextToken": token} if token else {}
        page = cases.search_cases(
            domainId=domain_id,
            filter={"field": {"equalTo": {"id": "template_id", "value": {"stringValue": template_id}}}},
            fields=[{"id": "title"}],
            **kw,
        )
        for hit in page.get("cases", []):
            got = {f["id"]: f["value"].get("stringValue") for f in hit.get("fields", [])}
            if got.get("title") in titles:
                found.add(got["title"])
        token = page.get("nextToken")
        if not token:
            return found


def _new_case(ctx, cases, domain_id, template_id, title, customer):
    made = cases.create_case(
        domainId=domain_id,
        templateId=template_id,
        fields=[
            {"id": "title", "value": {"stringValue": title}},
            {"id": "customer_id", "value": {"stringValue": customer}},
        ],
    )
    ctx.on_cleanup(
        _teardown(lambda c=made["caseId"]: cases.delete_case(domainId=domain_id, caseId=c), _GONE)
    )
    case_id = made["caseId"]
    assert re.fullmatch(_CASES_ID, case_id), f"CreateCase returned a caseId of length {len(case_id)} off its pattern"
    return case_id


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Cases resolves customer_id in Customer Profiles: once the profile is deleted there, CreateCase
    naming it is refused with ValidationException and writes no case, while a live profile still works.

    Reference: https://docs.aws.amazon.com/connect/latest/APIReference/API_connect-cases_CreateCase.html
    """
    profiles = ctx.client("customer-profiles")
    cases = ctx.client("connectcases")

    pdomain = ctx.unique_name("sim2real-xsvc-ccdp-")
    profiles.create_domain(DomainName=pdomain, DefaultExpirationDays=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: profiles.delete_domain(DomainName=pdomain), _GONE))
    gone_id = profiles.create_profile(DomainName=pdomain, FirstName="Martha", LastName="Rivera")["ProfileId"]
    live_id = profiles.create_profile(DomainName=pdomain, FirstName="Paulo", LastName="Santos")["ProfileId"]
    assert re.fullmatch(_PROFILE_ID, gone_id) and re.fullmatch(_PROFILE_ID, live_id), (
        "CreateProfile returned a ProfileId off its 32-hex pattern"
    )

    made_domain = cases.create_domain(name=ctx.unique_name("sim2real-xsvc-ccdp-"))
    domain_id = made_domain["domainId"]
    ctx.on_cleanup(lambda: _drop_cases_domain(cases, domain_id))
    assert re.fullmatch(_CASES_ID, domain_id), f"CreateDomain returned a domainId of length {len(domain_id)} off its pattern"
    shape = rf"arn:([^:]+):cases:{re.escape(ctx.region)}:{ctx.account}:domain/{re.escape(domain_id)}"
    parsed = re.fullmatch(shape, made_domain["domainArn"])
    assert parsed, "CreateDomain returned a domainArn that is not this domain's in this Region and account"
    partition = parsed.group(1)
    base = f"arn:{partition}:profile:{ctx.region}:{ctx.account}:domains/{pdomain}/profiles/"
    gone_arn, live_arn = base + gone_id, base + live_id
    deadline = time.monotonic() + _cap(ctx, 90.0)
    status = cases.get_domain(domainId=domain_id)["domainStatus"]
    while status == "CreationInProgress" and time.monotonic() < deadline:
        time.sleep(2.0)
        status = cases.get_domain(domainId=domain_id)["domainStatus"]
    assert status == "Active", f"the cases domain settled in {status!r}, expected 'Active'"
    template_id = cases.create_template(
        domainId=domain_id, name=ctx.unique_name("sim2real-xsvc-ccdp-"), status="Active"
    )["templateId"]
    ctx.on_cleanup(
        _teardown(lambda: cases.delete_template(domainId=domain_id, templateId=template_id), _GONE)
    )
    assert re.fullmatch(_CASES_ID, template_id), (
        f"CreateTemplate returned a templateId of length {len(template_id)} off its pattern"
    )

    first_title = ctx.unique_name("sim2real-case-before-")
    first = _new_case(ctx, cases, domain_id, template_id, first_title, gone_arn)
    stored = cases.get_case(domainId=domain_id, caseId=first, fields=[{"id": "customer_id"}])
    held = {f["id"]: f["value"].get("stringValue") for f in stored["fields"]}
    assert held.get("customer_id") == gone_arn, (
        f"the case stores customer_id {held.get('customer_id')!r}, not the profile it was created with"
    )

    profiles.delete_profile(DomainName=pdomain, ProfileId=gone_id)
    refused_title = ctx.unique_name("sim2real-case-after-")
    refusal = None
    deadline = time.monotonic() + _cap(ctx, 60.0)
    for attempt in range(8):
        try:
            _new_case(ctx, cases, domain_id, template_id, refused_title, gone_arn)
        except ClientError as exc:
            refusal = exc
            break
        if time.monotonic() > deadline:
            break
        refused_title = ctx.unique_name("sim2real-case-after-")
        time.sleep(min(2.0 * 2**attempt, 10.0))
    assert refusal is not None, "CreateCase kept accepting a customer_id whose profile was deleted"
    err = refusal.response["Error"]
    assert err.get("Code") == "ValidationException", (
        f"CreateCase naming the deleted profile answered {err.get('Code')!r}, expected ValidationException"
    )
    assert err.get("Message") == "No customer profile found for customer_id value.", (
        f"the refusal's message was {err.get('Message')!r}"
    )

    control_title = ctx.unique_name("sim2real-case-live-")
    _new_case(ctx, cases, domain_id, template_id, control_title, live_arn)
    want = {first_title, control_title}
    deadline = time.monotonic() + _cap(ctx, 120.0)
    seen = _titles_found(cases, domain_id, template_id, want | {refused_title})
    while not want <= seen and time.monotonic() < deadline:
        time.sleep(2.0)
        seen = _titles_found(cases, domain_id, template_id, want | {refused_title})
    assert want <= seen, f"SearchCases finds {sorted(seen)!r} of the accepted cases {sorted(want)!r}"
    assert refused_title not in seen, "SearchCases finds a case for the refused CreateCase"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
