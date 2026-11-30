"""credentialed-pull-source-without-url-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "credentialed-pull-source-without-url-rejected"
GROUP = "pull-input-credentials"
SERVICES = ["medialive", "ssm"]


def _unless_missing(undo, *codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _bad_request(fn):
    """``(code, message)`` of the refusal; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the input was created: {out.get('Input', out)!r}")


def _our_inputs(ml, name):
    pages = ml.get_paginator("list_inputs").paginate()
    return [i["Id"] for page in pages for i in page["Inputs"] if i["Name"] == name]


def _delete_and_settle(ml, input_id):
    ml.delete_input(InputId=input_id)
    stop = time.monotonic() + 40
    while True:
        try:
            if ml.describe_input(InputId=input_id)["State"] == "DELETED":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("the input did not reach DELETED within 40 s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A pull source that names a Parameter Store password but no URL is refused and creates no
    input; the same sources with their URLs are accepted.

    Reference: https://docs.aws.amazon.com/medialive/latest/apireference/inputs.html
    """
    ml, ssm = ctx.client("medialive"), ctx.client("ssm")
    secret = ctx.unique_name("sim2real-xsvc-nourl-")
    ssm.put_parameter(Name=secret, Value="pull-password", Type="SecureString",
                      Tags=[{"Key": "sim2real", "Value": "pull-source-url"}])
    ctx.on_cleanup(_unless_missing(lambda: ssm.delete_parameter(Name=secret), "ParameterNotFound"))

    name = ctx.unique_name("sim2real-xsvc-nourl-in-")
    without_url = [{"Username": "edge", "PasswordParam": secret},
                   {"Username": "edge", "PasswordParam": secret}]
    got = _bad_request(lambda: ml.create_input(
        Name=name, Type="URL_PULL", Sources=without_url, Tags={"sim2real": "pull-source-url"}))
    assert got == ("BadRequestException", "Must specify URL for inputSource"), (
        f"a credentialed source without a URL was answered {got!r}")
    assert _our_inputs(ml, name) == [], "the refused request created an input"

    with_url = [dict(s, Url=f"https://example.com/edge/{leg}/stream.m3u8")
                for s, leg in zip(without_url, ("a", "b"))]
    input_id = ml.create_input(Name=name, Type="URL_PULL", Sources=with_url,
                               Tags={"sim2real": "pull-source-url"})["Input"]["Id"]
    ctx.on_cleanup(lambda iid=input_id: _delete_and_settle(ml, iid))
    assert re.fullmatch(r"[0-9]+", input_id), f"CreateInput returned an input id {input_id!r}"
    assert _our_inputs(ml, name) == [input_id], "the accepted input is not listed once by name"
    params = {s["PasswordParam"] for s in ml.describe_input(InputId=input_id)["Sources"]}
    assert params == {secret}, f"the accepted sources carry password parameters {params!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
