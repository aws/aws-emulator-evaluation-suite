"""input-source-eks-label-value-over-63-characters-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "input-source-eks-label-value-over-63-characters-rejected"
GROUP = "input-sources"
SERVICES = ["resiliencehubv2"]

_ASSUMABLE_BY_RESILIENCEHUB = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "resiliencehub.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call, undo):
    """(code, message) of the refusal ``call()`` raises; a success registers ``undo(answer)``
    as a cleanup of what it created, then fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    undo(answer)
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _service_arn(ctx, rh, iam) -> str:
    """A service of this check with its own invoker role; both are deleted in cleanup."""
    role = ctx.unique_name("sim2real-behav-rhv2-eksv-role-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUMABLE_BY_RESILIENCEHUB,
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    not_yet = (f"Cannot assume invoker role '{role}'. Ensure the role exists and its trust policy "
               "allows access.")
    name = ctx.unique_name("sim2real-behav-rhv2-eksv-")
    for attempt in range(10):
        try:
            arn = rh.create_service(name=name, regions=[ctx.region],
                                    permissionModel={"invokerRoleName": role},
                                    tags={"sim2real": CHECK})["service"]["serviceArn"]
            break
        except ClientError as exc:
            # A new role is refused with this message until IAM has propagated it.
            if exc.response["Error"].get("Message") != not_yet or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda a=arn: rh.delete_service(serviceArn=a), "ResourceNotFoundException"))
    form = (rf"arn:aws(-[a-z]+)*:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:"
            rf"service/{re.escape(name)}:[a-z0-9]{{6}}")
    assert re.fullmatch(form, arn), (
        "the service ARN must be service/<name sent>:<six-character id> in this Region and account"
    )
    return arn


def _sources(rh, arn: str) -> dict:
    """Every input source of the service, by id, paged to the end."""
    found, token = {}, None
    while True:
        page = rh.list_input_sources(serviceArn=arn, **({"nextToken": token} if token else {}))
        for summary in page["inputSourceSummaries"]:
            found[summary["inputSourceId"]] = summary
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An EKS label selector value holds at most 63 characters: 63 passes validation to the
    cluster access check (AccessDeniedException), 64 is refused with ValidationException.
    """
    rh = ctx.client("resiliencehubv2")
    arn = _service_arn(ctx, rh, ctx.client("iam"))
    def _drop_source(r):
        """Delete what a request that was expected to be refused created anyway."""
        ctx.on_cleanup(_teardown(
            lambda s=r["inputSourceId"]: rh.delete_input_source(serviceArn=arn, inputSourceId=s),
            "ResourceNotFoundException"))

    cluster = f"arn:aws:eks:{ctx.region}:{ctx.account}:cluster/{ctx.unique_name('sim2real-behav-eks-')}"

    def selector(value: str) -> dict:
        return {"eks": {"clusterArn": cluster, "namespaces": ["storefront"],
                        "labelSelector": {"matchExpressions": [
                            {"key": "tier", "operator": "IN", "values": [value]}]}}}

    # At 63 characters the request passes validation and reaches the cluster access check,
    # which the invoker role (no permissions) fails, so no input source is ever created.
    code, message = _refusal(
        lambda: rh.create_input_source(serviceArn=arn, resourceConfiguration=selector("a" * 63)), _drop_source
    )
    assert (code, message) == (
        "AccessDeniedException", f"The invoker role does not have access to the EKS cluster: {cluster}"
    ), f"a 63-character label value must pass validation; answered {code!r}: {message!r}"

    code, message = _refusal(
        lambda: rh.create_input_source(serviceArn=arn, resourceConfiguration=selector("a" * 64)), _drop_source
    )
    expected = "[instance failed to match exactly one schema (matched 0 out of 7)]"
    assert (code, message) == ("ValidationException", expected), (
        f"a 64-character label value answered {code!r}: {message!r}"
    )

    listed = _sources(rh, arn)
    assert listed == {}, f"neither request may create an input source, listed {sorted(listed)!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
