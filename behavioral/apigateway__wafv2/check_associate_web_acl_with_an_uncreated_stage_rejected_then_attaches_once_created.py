"""associate-web-acl-with-an-uncreated-stage-rejected-then-attaches-once-created."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-web-acl-with-an-uncreated-stage-rejected-then-attaches-once-created"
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


def _delete_acl(waf, name, acl_id):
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


def _stage_resources(waf, acl_arn):
    found = waf.list_resources_for_web_acl(WebACLArn=acl_arn, ResourceType="API_GATEWAY")
    return sorted(found["ResourceArns"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateWebACL refuses, as nonexistent, a stage the REST API never created, while the ACL
    attaches to the API's existing stage; once the stage is created, the identical call attaches.
    """
    ag = ctx.client("apigateway")
    waf = ctx.client("wafv2")

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-pendingstage-"),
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
    ag.create_stage(restApiId=api_id, stageName="ready", deploymentId=deployment_id)
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="ready"),
                             "NotFoundException"))

    acl_name = ctx.unique_name("sim2real-xsvc-pendingstage-acl-")
    acl = waf.create_web_acl(
        Name=acl_name, Scope="REGIONAL", DefaultAction={"Allow": {}}, Rules=[],
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": "pendingstageacl"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id, acl_arn = acl["Id"], acl["ARN"]
    ctx.on_cleanup(lambda: _delete_acl(waf, acl_name, acl_id))

    def stage_arn(stage):
        return f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{stage}"

    ready_arn, pending_arn = stage_arn("ready"), stage_arn("pending")
    _attach(ctx, waf, acl_arn, ready_arn)
    ctx.on_cleanup(_teardown(lambda: waf.disassociate_web_acl(ResourceArn=ready_arn),
                             "WAFNonexistentItemException"))
    ctx.on_cleanup(_teardown(lambda: waf.disassociate_web_acl(ResourceArn=pending_arn),
                             "WAFNonexistentItemException"))

    code, message = _refusal(
        lambda: waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=pending_arn))
    assert (code, message) == (
        "WAFNonexistentItemException",
        "AWS WAF couldn’t perform the operation because your resource doesn’t exist.",
    ), f"associating the uncreated stage gave {code!r}: {message!r}"
    listed = _stage_resources(waf, acl_arn)
    assert listed == [ready_arn], f"after the refusal the ACL lists {len(listed)} stage(s), not 1"
    unattached = _refusal(lambda: ag.get_stage(restApiId=api_id, stageName="pending"))
    assert unattached[0] == "NotFoundException", f"the uncreated stage read as {unattached!r}"

    ag.create_stage(restApiId=api_id, stageName="pending", deploymentId=deployment_id)
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="pending"),
                             "NotFoundException"))
    _attach(ctx, waf, acl_arn, pending_arn)

    attached = waf.get_web_acl_for_resource(ResourceArn=pending_arn).get("WebACL") or {}
    assert (attached.get("ARN"), attached.get("Name")) == (acl_arn, acl_name), (
        f"the new stage reports web ACL {attached.get('Name')!r}, expected {acl_name!r}"
    )
    listed = _stage_resources(waf, acl_arn)
    assert listed == sorted([ready_arn, pending_arn]), (
        f"the ACL lists {len(listed)} stage(s), expected both stages of the API"
    )
    view = ag.get_stage(restApiId=api_id, stageName="pending")
    assert view.get("webAclArn") == acl_arn, (
        f"API Gateway reports webAclArn {'set' if view.get('webAclArn') else 'unset'} on the new "
        "stage, expected the associated ACL"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
