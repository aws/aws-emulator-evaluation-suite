"""list-closed-executions-outside-permitted-tag-filter-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-closed-executions-outside-permitted-tag-filter-rejected"
GROUP = "authorization"
SERVICES = ["swf"]

_DOMAIN = "sim2real-swf-shared"
_VERSION = "v1"
# what a just-created key or inline policy can answer before IAM has propagated it
_IAM_SETTLING = ("UnrecognizedClientException", "InvalidClientTokenId", "AccessDeniedException")


def _domain(swf) -> str:
    """The reusable domain: registered when missing, undeprecated when deprecated (no domain delete exists)."""
    try:
        status = swf.describe_domain(name=_DOMAIN)["domainInfo"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnknownResourceFault":
            raise
        status = "MISSING"
    try:
        if status == "MISSING":
            swf.register_domain(
                name=_DOMAIN, workflowExecutionRetentionPeriodInDays="1",
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        elif status == "DEPRECATED":
            swf.undeprecate_domain(name=_DOMAIN)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DomainAlreadyExistsFault":
            raise
    return _DOMAIN


def _swallow(code, call):
    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in code:
                raise
    return undo


def _reader(ctx, policy: dict):
    """A new IAM user granted only ``policy``, and an SWF client signing as it."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-swf-vis-")
    iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_swallow(("NoSuchEntity",), lambda: iam.delete_user(UserName=name)))
    iam.put_user_policy(UserName=name, PolicyName="closed-by-tag", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_swallow(("NoSuchEntity",), lambda: iam.delete_user_policy(UserName=name, PolicyName="closed-by-tag")))
    key = iam.create_access_key(UserName=name)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_swallow(("NoSuchEntity",), lambda: iam.delete_access_key(UserName=name, AccessKeyId=key_id)))
    return name, ctx.client(
        "swf", creds={"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]}
    )


def _closed_by_tag(client, domain, tag, since) -> list:
    """Workflow ids of closed executions carrying ``tag``, every page."""
    ids, token = [], None
    while True:
        req = {"domain": domain, "startTimeFilter": {"oldestDate": since}, "tagFilter": {"tag": tag}}
        if token:
            req["nextPageToken"] = token
        page = client.list_closed_workflow_executions(**req)
        ids.extend(i["execution"]["workflowId"] for i in page["executionInfos"])
        token = page.get("nextPageToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A caller allowed ListClosedWorkflowExecutions only with one tag filter (swf:tagFilter.tag) lists
    the closed run tagged so, and is refused any other tag filter with AccessDeniedException.

    Reference: https://docs.aws.amazon.com/amazonswf/latest/developerguide/swf-dev-iam.policies.html
    """
    swf = ctx.client("swf")
    domain = _domain(swf)
    wf_type = {"name": ctx.unique_name("sim2real-tagscope-"), "version": _VERSION}
    swf.register_workflow_type(
        domain=domain,
        name=wf_type["name"],
        version=wf_type["version"],
        defaultTaskList={"name": ctx.unique_name("sim2real-tagscope-tl-")},
        defaultChildPolicy="TERMINATE",
        defaultTaskStartToCloseTimeout="60",
        defaultExecutionStartToCloseTimeout="600",
    )

    def _retire() -> None:
        _swallow(("TypeDeprecatedFault", "UnknownResourceFault"),
                 lambda: swf.deprecate_workflow_type(domain=domain, workflowType=wf_type))()
        _swallow(("UnknownResourceFault",), lambda: swf.delete_workflow_type(domain=domain, workflowType=wf_type))()

    ctx.on_cleanup(_retire)

    shown_tag = ctx.unique_name("sim2real-shown-")
    hidden_tag = ctx.unique_name("sim2real-hidden-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
    closed = {}
    for tag in (shown_tag, hidden_tag):
        workflow_id = ctx.unique_name("sim2real-tagscope-wf-")
        run_id = swf.start_workflow_execution(
            domain=domain, workflowId=workflow_id, workflowType=wf_type, tagList=[tag]
        )["runId"]
        ctx.on_cleanup(_swallow(("UnknownResourceFault",), lambda w=workflow_id, r=run_id:
                                swf.terminate_workflow_execution(domain=domain, workflowId=w, runId=r)))
        swf.terminate_workflow_execution(domain=domain, workflowId=workflow_id, runId=run_id)
        closed[tag] = workflow_id

    domain_arn = f"arn:aws:swf:{ctx.region}:{ctx.account}:/domain/{domain}"
    user, reader = _reader(ctx, {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "swf:ListClosedWorkflowExecutions",
            "Resource": domain_arn,
            "Condition": {"StringEquals": {"swf:tagFilter.tag": shown_tag}},
        }],
    })

    # bounded: covers both IAM settling and the closed-visibility index catching up
    delay, seen = 1.0, []
    for attempt in range(10):
        try:
            seen = _closed_by_tag(reader, domain, shown_tag, since)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _IAM_SETTLING or attempt == 9:
                raise
        if seen == [closed[shown_tag]]:
            break
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    assert seen == [closed[shown_tag]], f"permitted tag filter listed {seen!r}"

    try:
        leaked = _closed_by_tag(reader, domain, hidden_tag, since)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"a tag filter outside swf:tagFilter.tag was answered: {leaked!r}")
    assert got == (
        "AccessDeniedException",
        f"User: arn:aws:iam::{ctx.account}:user/{user} is not authorized to perform: "
        f"swf:ListClosedWorkflowExecutions on resource: {domain_arn} because no identity-based "
        "policy allows the swf:ListClosedWorkflowExecutions action",
    ), f"listing by the withheld tag answered {got!r}"

    # the withheld tag does select its run for a caller with no condition on the filter
    hidden = []
    for _ in range(10):
        hidden = _closed_by_tag(swf, domain, hidden_tag, since)
        if hidden:
            break
        time.sleep(2)
    assert hidden == [closed[hidden_tag]], f"unrestricted listing by the withheld tag gave {hidden!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
