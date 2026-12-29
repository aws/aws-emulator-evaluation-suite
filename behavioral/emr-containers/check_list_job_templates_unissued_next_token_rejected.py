"""list-job-templates-unissued-next-token-rejected."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-job-templates-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["emr-containers"]

RELEASE = "emr-6.15.0-latest"


def _refusal(call):
    """``(status, code, message)`` of the refused ``call``; raises if it was accepted."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"],
                err.get("Message", ""))
    raise AssertionError(
        f"ListJobTemplates accepted a nextToken it never issued and listed "
        f"{len(answer.get('templates', []))} template(s)"
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListJobTemplates follows a nextToken it issued, and refuses with ValidationException a
    well-formed nextToken it never issued; the issued token still pages the same after that.

    Reference: https://docs.aws.amazon.com/emr-on-eks/latest/APIReference/API_ListJobTemplates.html
    """
    emrc = ctx.client("emr-containers")
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-emrjt-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "emr-containers.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone_ok("NoSuchEntity", lambda: iam.delete_role(RoleName=role)))

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    mine = set()
    for i in range(2):
        tid = emrc.create_job_template(
            name=ctx.unique_name(f"sim2real-tpl{i}-"),
            clientToken=ctx.unique_name("tok-"),
            jobTemplateData={
                "executionRoleArn": role_arn,
                "releaseLabel": RELEASE,
                "jobDriver": {"sparkSubmitJobDriver": {
                    "entryPoint": "local:///usr/lib/spark/examples/src/main/python/pi.py"}},
            },
            tags={"sim2real": CHECK},
        )["id"]
        ctx.on_cleanup(lambda t=tid: _drop_template(emrc, t))
        assert re.fullmatch(r"[0-9a-z]{1,64}", tid), (
            f"CreateJobTemplate answered an id of length {len(tid)} outside its pattern"
        )
        mine.add(tid)

    # Positive control: the tokens ListJobTemplates issues lead through every new template.
    issued, listed = _walk(ctx, emrc, since, mine)
    assert mine <= set(listed) and len(listed) == len(set(listed)), (
        f"following issued tokens listed {len(set(listed) & mine)} of {len(mine)} new "
        f"templates in {len(listed)} entries"
    )
    assert 1 <= len(issued) <= 1024, f"the issued nextToken is {len(issued)} characters long"
    following = _ids(emrc.list_job_templates(createdAfter=since, maxResults=1, nextToken=issued))

    forged = "Q" * len(issued)
    assert forged != issued, "the unissued token must differ from the issued one"
    got = _refusal(lambda: emrc.list_job_templates(createdAfter=since, maxResults=1,
                                                   nextToken=forged))
    assert got == (400, "ValidationException", "Invalid NextToken Value"), (
        f"expected 400 ValidationException 'Invalid NextToken Value', got {got!r}"
    )

    again = _ids(emrc.list_job_templates(createdAfter=since, maxResults=1, nextToken=issued))
    assert again == following, (
        f"the issued token paged to {len(again)} template(s) after the refusal and "
        f"{len(following)} before it, or to a different one"
    )


def _ids(page):
    return [t["id"] for t in page["templates"]]


def _walk(ctx, emrc, since, mine):
    """Page with maxResults=1 until the listing ends; return the first issued token and every id.

    A page may be empty and still carry a nextToken, so a walk is repeated until it lists
    ``mine``: a new template may list late.
    """
    left = ctx.time_left()
    stop = time.monotonic() + max(30.0, min(180.0, (240.0 if left is None else left) - 30.0))
    while True:
        first_token, listed, token = None, [], None
        while True:
            query = {"createdAfter": since, "maxResults": 1}
            if token:
                query["nextToken"] = token
            page = emrc.list_job_templates(**query)
            listed.extend(_ids(page))
            token = page.get("nextToken")
            first_token = first_token or token
            if not token:
                break
            assert time.monotonic() < stop, f"still paging after {len(listed)} templates"
        if first_token and mine <= set(listed):
            return first_token, listed
        assert time.monotonic() < stop, (
            f"{len(mine - set(listed))} new template(s) never listed; a token was issued: "
            f"{bool(first_token)}"
        )
        time.sleep(2)


def _gone_ok(code, call) -> None:
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _drop_template(emrc, tid) -> None:
    try:
        emrc.delete_job_template(id=tid)
    except ClientError as exc:
        err = exc.response["Error"]
        # An absent template is refused with this exact ValidationException.
        if (err["Code"], err.get("Message")) != ("ValidationException",
                                                  "Template does not exist"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
