"""deleting-an-associated-stage-drops-it-from-the-web-acl-and-frees-the-acl-to-delete."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-an-associated-stage-drops-it-from-the-web-acl-and-frees-the-acl-to-delete"
GROUP = "webacl"
SERVICES = ["apigateway", "wafv2"]


def _teardown(undo, *not_found):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _delete_acl_if_present(waf, name, acl_id):
    """Delete the web ACL with a fresh lock token, waiting out a disassociation still settling."""
    for attempt in range(8):
        try:
            token = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFAssociatedItemException" or attempt == 7:
                raise
            time.sleep(2.0 * (2 ** min(attempt, 3)))


def _stages_listed(waf, acl_arn):
    return waf.list_resources_for_web_acl(WebACLArn=acl_arn, ResourceType="API_GATEWAY")[
        "ResourceArns"
    ]


def _until_empty(ctx, read, *, budget_s=180.0):
    """Poll ``read()`` until it returns an empty list; raise quoting the last count."""
    deadline = time.monotonic() + min(budget_s, max((ctx.time_left() or 900.0) - 60.0, 30.0))
    while True:
        seen = read()
        if not seen:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(seen)} resource(s) still listed after {budget_s}s")
        time.sleep(2.0)


def _attach(ctx, waf, acl_arn, stage_arn, *, budget_s=420.0):
    """AssociateWebACL, retried while WAF does not yet see a stage API Gateway just created."""
    deadline = time.monotonic() + min(budget_s, max((ctx.time_left() or 900.0) - 120.0, 30.0))
    pause = 2.0
    for attempt in range(10):
        try:
            waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "WAFUnavailableEntityException" or attempt == 9:
                raise
            if time.monotonic() + pause > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting an API Gateway stage removes its WAF association: the ACL stops listing it and
    DeleteWebACL, refused while the stage held the ACL, then succeeds.
    """
    ag = ctx.client("apigateway")
    waf = ctx.client("wafv2")

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-stagegone-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    deployment_id = ag.create_deployment(restApiId=api_id)["id"]
    kept, doomed = "kept", "doomed"
    for stage in (kept, doomed):
        ag.create_stage(restApiId=api_id, stageName=stage, deploymentId=deployment_id)
        ctx.on_cleanup(_teardown(lambda s=stage: ag.delete_stage(restApiId=api_id, stageName=s),
                                 "NotFoundException"))

    names = {}
    for role in (kept, doomed):
        name = ctx.unique_name(f"sim2real-xsvc-stagegone-{role}-")
        summary = waf.create_web_acl(
            Name=name, Scope="REGIONAL", DefaultAction={"Allow": {}}, Rules=[],
            VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                              "MetricName": f"stagegone{role}"},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Summary"]
        ctx.on_cleanup(lambda n=name, i=summary["Id"]: _delete_acl_if_present(waf, n, i))
        names[role] = (name, summary["Id"], summary["ARN"])

    arns = {s: f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{s}" for s in names}
    for stage, (_, _, acl_arn) in names.items():
        _attach(ctx, waf, acl_arn, arns[stage])
        ctx.on_cleanup(_teardown(lambda r=arns[stage]: waf.disassociate_web_acl(ResourceArn=r),
                                 "WAFNonexistentItemException"))

    doomed_name, doomed_id, doomed_arn = names[doomed]
    listed = _stages_listed(waf, doomed_arn)
    assert listed == [arns[doomed]], f"the ACL lists {len(listed)} stage(s) before the delete"
    token = waf.get_web_acl(Name=doomed_name, Scope="REGIONAL", Id=doomed_id)["LockToken"]
    code, message = _refusal(lambda: waf.delete_web_acl(
        Name=doomed_name, Scope="REGIONAL", Id=doomed_id, LockToken=token))
    assert (code, message) == (
        "WAFAssociatedItemException",
        "AWS WAF couldn’t perform the operation because your resource is being used by another "
        "resource or it’s associated with another resource.",
    ), f"deleting the associated ACL gave {code!r}: {message!r}"

    ag.delete_stage(restApiId=api_id, stageName=doomed)
    _until_empty(ctx, lambda: _stages_listed(waf, doomed_arn))

    gone = _refusal(lambda: ag.get_stage(restApiId=api_id, stageName=doomed))
    assert gone[0] == "NotFoundException", f"reading the deleted stage gave {gone!r}"

    token = waf.get_web_acl(Name=doomed_name, Scope="REGIONAL", Id=doomed_id)["LockToken"]
    waf.delete_web_acl(Name=doomed_name, Scope="REGIONAL", Id=doomed_id, LockToken=token)
    after = _refusal(lambda: waf.get_web_acl(Name=doomed_name, Scope="REGIONAL", Id=doomed_id))
    assert after[0] == "WAFNonexistentItemException", f"reading the deleted ACL gave {after!r}"

    # The sibling stage on the same API keeps its own association.
    kept_name, _, kept_arn = names[kept]
    holder = waf.get_web_acl_for_resource(ResourceArn=arns[kept]).get("WebACL") or {}
    assert (holder.get("ARN"), holder.get("Name")) == (kept_arn, kept_name), (
        f"the surviving stage reports web ACL {holder.get('Name')!r}, expected {kept_name!r}"
    )
    assert _stages_listed(waf, kept_arn) == [arns[kept]], "the surviving ACL lost its stage"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
