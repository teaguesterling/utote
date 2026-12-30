"""A route that only a signed-in person may use takes a JSON body and nothing else (final review I2). A cross-site <form enctype=text/plain>
can send JSON-looking text with no preflight, and a browser that sends neither Origin nor Sec-Fetch-Site gets past same_site_only. A
Content-Type other than application/json cannot be sent cross-site without a preflight, so refusing it closes that gap. The refusal spends nothing."""
import json
import pytest
from conftest import body, expect, refused
from test_dpop import human
from test_oauth import GOOD
from test_oauth_device import decide, started
from test_plans import approve, maintainer, propose, upgraded

TEXT = {"Content-Type": "text/plain"}


@pytest.mark.signin
def test_connect_device_refuses_a_text_plain_body_and_approves_nothing(ns):
    request = started(f"{ns.path}:write")
    sent = json.dumps({"user_code": request["user_code"], "action": "approve"})
    refused(human().post("/connect/device", content=sent, headers=TEXT), 415, "unsupported_media_type")
    expect(decide(request["user_code"]), 200)   # not approved, not spent by the refused request: this one is the first decision


@pytest.mark.signin
def test_connect_approve_refuses_a_text_plain_body(ns):
    form = {"app": ns.app, "ns": ns.path, "rights": ["read", "write"], "return": GOOD + "/app"}
    refused(human().post("/connect/approve", content=json.dumps(form), headers=TEXT), 415, "unsupported_media_type")
    assert "redirect" in body(human().post("/connect/approve", json=form))


@pytest.mark.signin
def test_plan_approve_refuses_a_text_plain_body(ns):
    plan = body(propose(maintainer(ns), [], manifest=upgraded(ns)))
    refused(human().post(ns.url(f"/plans/{plan['id']}/approve"), content=json.dumps({"sha256": plan["sha256"]}), headers=TEXT), 415, "unsupported_media_type")
    expect(approve(ns, plan), 200)   # the plan was not approved by the refused request
