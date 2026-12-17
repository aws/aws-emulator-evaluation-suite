"""list-provisioning-templates-single-item-pages-match-unpaged-listing."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-provisioning-templates-single-item-pages-match-unpaged-listing"
GROUP = "pagination"
SERVICES = ["iot"]

_BODY = json.dumps({
    "Parameters": {"SerialNumber": {"Type": "String"}},
    "Resources": {
        "device": {
            "Type": "AWS::IoT::Thing",
            "Properties": {"ThingName": {"Ref": "SerialNumber"}},
        },
        "credential": {
            "Type": "AWS::IoT::Certificate",
            "Properties": {"CertificateId": {"Ref": "AWS::IoT::Certificate::Id"}, "Status": "ACTIVE"},
        },
    },
})
_UNASSUMABLE = "The provisioning role cannot be assumed by AWS IoT"
# The account quota of fleet provisioning templates is a fixed 256, so a walk is bounded by it.
_MAX_PAGES = 260


def _drop(fn, *gone: str):
    """A cleanup that runs ``fn`` and tolerates only the resource's own not-found codes."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _provisioning_role(ctx, iam) -> str:
    """A role AWS IoT may assume, carrying only the thing-registration actions a template uses."""
    name = ctx.unique_name("sim2real-iot-prov-pg-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "iot.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["iot:CreateThing", "iot:DescribeThing"],
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="register", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _drop(lambda: iam.delete_role_policy(RoleName=name, PolicyName="register"), "NoSuchEntity")
    )
    return arn


def _create_template(ctx, iot, name: str, role_arn: str) -> None:
    """Create a template, retrying only while the new role is not yet assumable by AWS IoT."""
    for attempt in range(10):
        try:
            iot.create_provisioning_template(
                templateName=name,
                templateBody=_BODY,
                provisioningRoleArn=role_arn,
                enabled=False,
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidRequestException" or err.get("Message") != _UNASSUMABLE:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _drop(lambda n=name: iot.delete_provisioning_template(templateName=n),
              "ResourceNotFoundException")
    )


def _walk(iot, **extra) -> list[list[str]]:
    """Every page of ListProvisioningTemplates, as the template names on each page."""
    pages, token = [], None
    for _ in range(_MAX_PAGES):
        kwargs = dict(extra)
        if token:
            kwargs["nextToken"] = token
        resp = iot.list_provisioning_templates(**kwargs)
        pages.append([t["templateName"] for t in resp["templates"]])
        token = resp.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListProvisioningTemplates still paging after {_MAX_PAGES} pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Walking ListProvisioningTemplates one template per page yields each template exactly once,
    and the templates the walk finds are the ones a listing without a page size returns.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_ListProvisioningTemplates.html
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")

    role_arn = _provisioning_role(ctx, iam)
    own = [ctx.unique_name(f"sim2real-pg{i}-") for i in range(3)]
    for name in own:
        _create_template(ctx, iot, name, role_arn)
    wanted = set(own)

    deadline = time.monotonic() + 60
    while True:
        unpaged = [n for page in _walk(iot) for n in page]
        if wanted <= set(unpaged) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert wanted <= set(unpaged), (
        f"the unpaged listing is missing {sorted(wanted - set(unpaged))!r} of the 3 created templates"
    )

    paged = _walk(iot, maxResults=1)
    oversize = [p for p in paged if len(p) > 1]
    assert not oversize, f"maxResults=1 returned pages holding {[len(p) for p in oversize]!r} items"
    names = [n for page in paged for n in page]
    repeated = sorted({n for n in names if names.count(n) > 1})
    assert not repeated, f"single-item pages returned {len(repeated)} template(s) more than once"
    assert len(paged) >= 3, f"3 templates on single-item pages took only {len(paged)} page(s)"

    own_paged = sorted(n for n in names if n in wanted)
    own_unpaged = sorted(n for n in unpaged if n in wanted)
    assert own_paged == sorted(own), (
        f"the single-item walk found {len(own_paged)} of the 3 created templates"
    )
    assert own_paged == own_unpaged, (
        f"the paged walk found {len(own_paged)} created templates, the unpaged listing {len(own_unpaged)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
