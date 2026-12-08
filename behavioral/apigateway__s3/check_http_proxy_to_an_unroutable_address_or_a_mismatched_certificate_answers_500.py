"""http-proxy-to-an-unroutable-address-or-a-mismatched-certificate-answers-500."""
from __future__ import annotations

import time
from xml.etree import ElementTree

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-proxy-to-an-unroutable-address-or-a-mismatched-certificate-answers-500"
GROUP = "http-integrations"
SERVICES = ["apigateway", "s3"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account; back off a bounded number of times."""
    for attempt in range(7):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 6:
                raise
            time.sleep(2 * 2**attempt)


def _get(url: str, verify):
    resp = requests.get(url, timeout=40, verify=verify)
    return resp.status_code, resp.headers.get("x-amzn-ErrorType"), resp.text


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """An HTTP_PROXY integration to an .invalid host is refused, and one to an unroutable address or
    to a host its certificate does not name answers 500 even with insecureSkipVerification set.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_TlsConfig.html
    """
    s3 = ctx.client("s3")
    ag = ctx.client("apigateway")

    # A dotted bucket name is a host the regional wildcard certificate does not cover.
    bucket = f"{ctx.unique_name('sim2real-behav-tls-')}.dotted"
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "tls"}]})
    virtual_host = f"https://{bucket}.s3.{ctx.region}.amazonaws.com/"
    path_style = f"https://s3.{ctx.region}.amazonaws.com/{bucket}/"

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-tls-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    targets = {
        "pathstyle": (path_style, None),
        "mismatched": (virtual_host, None),
        "skipverify": (virtual_host, {"insecureSkipVerification": True}),
        "unresolvable": ("https://backend.unresolvable.invalid/", None),
        # A documentation-range address: nothing answers, so the integration times out.
        "unroutable": ("http://192.0.2.10/", None),
    }
    refused = {}
    for part, (uri, tls) in targets.items():
        res = ag.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
        ag.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="NONE")
        try:
            ag.put_integration(
                restApiId=api_id, resourceId=res, httpMethod="GET", type="HTTP_PROXY",
                integrationHttpMethod="GET", uri=uri, timeoutInMillis=5000,
                **({"tlsConfig": tls} if tls else {}),
            )
        except ClientError as exc:
            refused[part] = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            ag.delete_resource(restApiId=api_id, resourceId=res)
    want_refused = {"unresolvable": ("BadRequestException", "Invalid HTTP endpoint specified for URI")}
    assert refused == want_refused, f"PutIntegration refused {refused!r}, expected {want_refused!r}"
    plain = ag.get_integration(restApiId=api_id, resourceId=res, httpMethod="GET")
    ag.create_deployment(restApiId=api_id, stageName="tls")
    base = ctx.rest_api_url(api_id, "tls")

    deadline = time.monotonic() + 150
    while True:
        try:
            control = _get(f"{base}/pathstyle", ctx.http_verify)
        except requests.ConnectionError as exc:  # a new stage host can take a moment to resolve
            control = (None, None, repr(exc))
        if control[0] is not None and control[1] is None:  # answered by S3, not the gateway
            break
        assert time.monotonic() < deadline, f"the stage never reached the bucket: {control!r}"
        time.sleep(2.0)

    answers = {part: _get(f"{base}/{part}", ctx.http_verify) for part in targets
               if part not in refused}
    status, error_type, text = answers.pop("pathstyle")
    doc = ElementTree.fromstring(text)
    s3_error = (status, error_type, doc.findtext("Code"), doc.findtext("Message"))
    assert s3_error == (403, None, "AccessDenied", "Access Denied"), (
        f"the bucket's own host answered {s3_error!r}"
    )
    # Skipping certificate verification does not admit a certificate for another host name.
    failed = (500, "InternalServerErrorException", '{"message": "Internal server error"}')
    want = {"mismatched": failed, "skipverify": failed, "unroutable": failed}
    assert answers == want, f"the failing integrations answered {answers!r}, expected {want!r}"
    assert "tlsConfig" not in plain, f"an integration without tlsConfig stored {plain!r}"
    skip = ag.get_integration(restApiId=api_id, resourceId=next(
        r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/skipverify"
    ), httpMethod="GET")
    assert skip.get("tlsConfig") == {"insecureSkipVerification": True}, (
        f"tlsConfig did not round-trip: {skip.get('tlsConfig')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
