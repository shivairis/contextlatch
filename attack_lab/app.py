"""Standalone, localhost-only harness for exercising the real middleware."""

import time

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import JSONResponse
from starlette.routing import Route

from contextlatch import ContextLatchMiddleware, SessionContextGate
from contextlatch_core.evidence import evidence_item


SCENARIOS = {
    "normal": "Unchanged request context",
    "user_agent": "Changed client-asserted User-Agent on a critical action",
    "missing": "Required signal unavailable on a critical action",
    "stale": "Stale request evidence on a critical action",
    "lookup_unavailable": "Coarse external country lookup unavailable on a critical action",
    "lookup_stale": "Coarse external country lookup is stale on a critical action",
    "forwarded_spoof": "Untrusted X-Forwarded-For spoof attempt",
    "trusted_proxy": "Validated trusted-proxy-derived address",
    "stepup_success": "Step-up succeeds, baseline refreshes, retry reaches route",
    "stepup_failure": "Step-up fails; protected request remains blocked",
    "revoke": "Validated address and transport drift exceed policy",
}


def _browser(agent):
    value = str(agent).lower()
    return "Firefox" if "firefox" in value else "Safari" if "safari" in value else "Chrome"


def _request_host(scenario):
    gate = SessionContextGate(weights={"ip": 0.55, "browser": 0.20,
                                      "operating_system": 0.10, "transport": 0.15})
    sessions = {}
    route_reached = []
    baseline = {"ip": "198.51.100.25", "browser": "Chrome",
                "operating_system": "macOS", "transport": "HTTPS"}
    baseline_evidence = [
        evidence_item("ip", "198.51.100.0/24", "server_observed", validated=True,
                      validation="Direct peer supplied by the local test host."),
        evidence_item("browser", "Chrome", "client_asserted"),
        evidence_item("operating_system", "macOS", "client_asserted"),
        evidence_item("transport", "HTTPS", "server_observed", validated=True,
                      validation="The local test host explicitly marks this transport observation."),
        {**evidence_item("country_lookup", "IN", "externally_inferred", validated=True,
                      validation="Controlled lab lookup result; not physical location.",
                      limitation="An IP-derived estimate, not identity or physical-location evidence."),
         "required_for_sensitive_action": True},
    ]
    gate.capture_with_evidence(sessions.setdefault("test", {}), baseline, baseline_evidence)

    async def observe(request):
        context = dict(baseline)
        evidence = [dict(item) for item in baseline_evidence]
        if scenario in {"user_agent", "stepup_success", "stepup_failure"}:
            context["browser"] = "Firefox"
            evidence[1] = evidence_item("browser", "Firefox", "client_asserted",
                                        limitation="The browser can choose this header value.")
        elif scenario == "missing":
            evidence[1] = evidence_item("browser", None, "unavailable", freshness="unavailable")
        elif scenario == "stale":
            evidence[0] = evidence_item("ip", "198.51.100.0/24", "server_observed",
                                        validated=True, freshness="stale",
                                        observed_at=time.time() - 900)
        elif scenario == "lookup_unavailable":
            evidence[4] = {**evidence_item("country_lookup", None, "unavailable",
                                           freshness="unavailable",
                                           limitation="Controlled external-lookup outage case."),
                           "required_for_sensitive_action": True}
        elif scenario == "lookup_stale":
            evidence[4] = {**evidence_item("country_lookup", "IN", "externally_inferred",
                                           validated=True, freshness="stale",
                                           observed_at=time.time() - 900,
                                           validation="Controlled local lookup cache entry.",
                                           limitation="Stale IP-derived estimate; not physical location."),
                           "required_for_sensitive_action": True}
        elif scenario == "trusted_proxy":
            # The harness represents a host that has explicitly allowlisted and
            # validated its immediate proxy peer. Forwarded headers are ignored
            # in every other scenario.
            context["ip"] = "203.0.113.9"
            evidence[0] = evidence_item(
                "ip", "203.0.113.0/24", "trusted_proxy_derived", validated=True,
                validation="Controlled lab allowlist accepted the immediate local proxy peer.",
                limitation="A consuming host must implement its own trusted-proxy validation.",
            )
        elif scenario == "revoke":
            context.update({"ip": "203.0.113.9", "transport": "HTTP"})
            evidence[0] = evidence_item(
                "ip", "203.0.113.0/24", "server_observed", validated=True,
                validation="Controlled test host supplied the direct peer address.",
            )
            evidence[3] = evidence_item(
                "transport", "HTTP", "server_observed", validated=True,
                validation="Controlled test host supplied the request scheme.",
            )
        elif scenario == "forwarded_spoof":
            # Do not inspect or trust the X-Forwarded-For request header.
            context["ip"] = baseline["ip"]
        return {"context": context, "evidence": evidence}

    async def resolve(request):
        return sessions.get("test") if request.cookies.get("lab_session") == "local-test-session" else None

    async def revoke(session, request):
        session["revoked"] = True

    async def protected(request):
        route_reached.append(request.url.path)
        return JSONResponse({"host_route_ran": True, "action": "protected transfer preview"})

    host = Starlette(
        routes=[Route("/transfer", protected, methods=["GET"])],
        middleware=[Middleware(
            ContextLatchMiddleware,
            session_resolver=resolve,
            revoke_session=revoke,
            gate=gate,
            observe_evidence=observe,
            should_protect=lambda request: True,
            action_sensitivity=lambda request: "critical",
        )],
    )
    return host, gate, sessions["test"], route_reached


async def _make_request(host, scenario):
    headers = {"cookie": "lab_session=local-test-session", "user-agent": "Chrome/123"}
    if scenario in {"user_agent", "stepup_success", "stepup_failure"}:
        headers["user-agent"] = "Firefox/123"
    if scenario in {"forwarded_spoof", "trusted_proxy"}:
        headers["x-forwarded-for"] = "203.0.113.9"
    transport = httpx.ASGITransport(app=host, client=("127.0.0.1", 43210))
    async with httpx.AsyncClient(transport=transport, base_url="http://contextlatch-lab.local") as client:
        return await client.get("/transfer", headers=headers)


async def run_scenario(scenario):
    if scenario not in SCENARIOS:
        raise HTTPException(status_code=422, detail="Unknown controlled lab scenario.")
    host, gate, server_session, route_reached = _request_host(scenario)
    response = await _make_request(host, scenario)
    try:
        body = response.json()
    except ValueError:
        body = {}
    decision = body.get("detail", {}).get("decision", {}) if isinstance(body.get("detail"), dict) else {}
    if scenario in {"stepup_success", "stepup_failure"}:
        first = response.status_code
        if scenario == "stepup_success":
            # This is a controlled host callback in the lab, not an assertion
            # that the harness verified a real user's authenticator.
            context = {"ip": "198.51.100.25", "browser": "Firefox",
                       "operating_system": "macOS", "transport": "HTTPS"}
            evidence = [
                evidence_item(
                    "ip", "198.51.100.0/24", "server_observed", validated=True,
                    validation="Controlled test host supplied the direct peer address.",
                ),
                evidence_item("browser", "Firefox", "client_asserted"),
                evidence_item("operating_system", "macOS", "client_asserted"),
                evidence_item(
                    "transport", "HTTPS", "server_observed", validated=True,
                    validation="Controlled test host supplied the request scheme.",
                ),
                {**evidence_item("country_lookup", "IN", "externally_inferred", validated=True,
                                 validation="Controlled lab lookup result; not physical location."),
                 "required_for_sensitive_action": True},
            ]
            gate.capture_with_evidence(server_session, context, evidence)
            retry = await _make_request(host, scenario)
            route_reached_after_retry = retry.status_code == 200
            response_code = retry.status_code
            final_decision = "ALLOW" if route_reached_after_retry else "BLOCKED"
        else:
            route_reached_after_retry = False
            response_code = first
            final_decision = "STEP_UP" if first == 428 else body.get("detail", {}).get("code", "BLOCKED")
        return {
            "scenario": scenario, "title": SCENARIOS[scenario], "controlled_test_data": True,
            "first_http_status": first, "http_status": response_code,
            "decision": final_decision, "reason_codes": decision.get("reason_codes", []),
            "evidence": decision.get("evidence", []), "route_ran": route_reached_after_retry,
            "sequence": ["middleware returned HTTP 428 before route", "host test callback " + ("refreshed baseline" if scenario == "stepup_success" else "did not refresh baseline"), "retry " + ("reached route" if route_reached_after_retry else "remained blocked")],
        }
    return {
        "scenario": scenario, "title": SCENARIOS[scenario], "controlled_test_data": True,
        "http_status": response.status_code,
        "decision": decision.get("decision", body.get("code", "ALLOW")),
        "reason_codes": decision.get("reason_codes", []),
        "evidence": decision.get("evidence", []),
        "route_ran": bool(route_reached),
        "forwarded_header": "ignored by default" if scenario == "forwarded_spoof" else "not supplied",
        "host_session_revoked": bool(server_session.get("revoked")),
    }


app = FastAPI(title="ContextLatch Controlled Attack Lab", version="0.2.0")


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    buttons = "".join(
        f'<button type="button" data-scenario="{key}">{label}</button>'
        for key, label in SCENARIOS.items()
    )
    nonce = getattr(request.state, "csp_nonce", "")
    return HTMLResponse(f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ContextLatch · Controlled Attack Lab</title><style>
      :root{{font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#172b3f;background:#f2f5f7}}body{{margin:0}}header{{background:#123047;color:white;padding:30px max(24px,calc((100vw - 1180px)/2))}}header p{{color:#c3d3db;max-width:750px;line-height:1.6}}main{{max-width:1180px;margin:28px auto;padding:0 24px}}.label{{font-size:11px;letter-spacing:.16em;font-weight:700;color:#147d70}}h1{{margin:8px 0;font-size:32px}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px}}button{{text-align:left;padding:16px;border:1px solid #d6e0e5;border-radius:10px;background:white;color:#20384a;font-weight:650;cursor:pointer}}button:hover{{border-color:#168776;box-shadow:0 4px 14px #1b394015}}button:disabled{{opacity:.6;cursor:wait}}section{{background:white;padding:20px;border:1px solid #dce4e8;border-radius:14px;margin:18px 0}}#result{{display:none}}.meta{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:16px 0}}.meta div{{background:#f5f8f9;padding:12px;border-radius:8px}}.meta b{{display:block;font-size:10px;letter-spacing:.1em;color:#6d7f89;margin-bottom:5px}}table{{border-collapse:collapse;width:100%;font-size:13px}}th,td{{text-align:left;padding:10px;border-bottom:1px solid #e5eaed;vertical-align:top}}th{{font-size:10px;letter-spacing:.1em;color:#73828a}}code{{overflow-wrap:anywhere}}small,.note{{color:#637580;line-height:1.55}}.decision{{font-size:22px;font-weight:750}}footer{{margin:30px 0;color:#74858d;font-size:12px}}@media(max-width:600px){{header{{padding:24px}}h1{{font-size:26px}}main{{padding:0 14px}}}}</style></head><body>
      <header><div class="label" style="color:#74d5be">LOCAL SECURITY EXERCISE · TEST DATA ONLY</div><h1>Controlled middleware lab</h1><p>Each scenario sends a request through the real ContextLatch middleware mounted around an isolated example host. The lab runs only in-process against that local host; it does not contact external websites or use real user sessions.</p></header>
      <main><section><div class="label">SCENARIO RUNNER</div><h2>Choose a controlled case</h2><p class="note">Responses, route execution, evidence source, and reason codes are returned by the middleware/host request flow. The step-up cases explicitly use a test callback and do not verify a real authenticator.</p><div class="grid">{buttons}</div></section><section id="result"><div class="label">LATEST RUN · CONTROLLED TEST DATA</div><div id="title" class="decision"></div><div class="meta" id="summary"></div><h3>Observed evidence and policy reasons</h3><table><thead><tr><th>Signal</th><th>Minimized value</th><th>Source</th><th>Freshness</th><th>Reason / limitation</th></tr></thead><tbody id="evidence"></tbody></table><h3>Request sequence</h3><ol id="sequence"></ol><p class="note">This is an executable policy demonstration. It does not measure real attack detection rates, and scenario names do not assert an actual attack occurred.</p></section><footer>ContextLatch · Attack lab · Bind to 127.0.0.1 only</footer></main><script nonce="{nonce}">
      const LAB_PREFIX=location.pathname.startsWith('/attack-lab')?'/attack-lab':'';
      const buttons=[...document.querySelectorAll('button[data-scenario]')];
      const result=document.getElementById('result');
      function cell(value){{const node=document.createElement('td');node.textContent=value??'—';return node;}}
      function showFailure(message){{result.style.display='block';document.getElementById('title').textContent='Scenario could not run';document.getElementById('summary').textContent=message;document.getElementById('evidence').replaceChildren();document.getElementById('sequence').replaceChildren();result.scrollIntoView({{behavior:'smooth'}});}}
      async function runCase(name){{buttons.forEach(b=>b.disabled=true);result.style.display='block';document.getElementById('title').textContent='Running controlled request…';document.getElementById('summary').textContent='Sending this case through the local ContextLatch middleware.';try{{const r=await fetch(`${{LAB_PREFIX}}/api/scenarios/${{encodeURIComponent(name)}}`,{{method:'POST',headers:{{'Accept':'application/json'}}}});const d=await r.json();if(!r.ok)throw new Error(d.detail||`HTTP ${{r.status}}`);document.getElementById('title').textContent=d.title;const vals=[['DECISION',d.decision],['HTTP RESULT',d.http_status],['PROTECTED ROUTE RAN',d.route_ran?'YES':'NO'],['SESSION REVOKED',d.host_session_revoked?'YES':'NO']];const summary=document.getElementById('summary');summary.replaceChildren(...vals.map(([k,v])=>{{const card=document.createElement('div');const label=document.createElement('b');label.textContent=k;card.append(label,document.createTextNode(String(v)));return card;}}));const evidence=document.getElementById('evidence');evidence.replaceChildren();for(const item of (d.evidence||[])){{const row=document.createElement('tr');for(const value of [item.name,item.value??'Unavailable',item.source,item.freshness,[item.limitation,item.validation].filter(Boolean).join(' ')])row.append(cell(value));evidence.append(row);}}if(!evidence.children.length){{const row=document.createElement('tr');const empty=cell('No evidence details returned.');empty.colSpan=5;row.append(empty);evidence.append(row);}}const sequence=document.getElementById('sequence');sequence.replaceChildren(...(d.sequence||[`Middleware decision: ${{d.decision}}`,...(d.reason_codes||[])]).map(value=>{{const item=document.createElement('li');item.textContent=value;return item;}}));result.scrollIntoView({{behavior:'smooth'}})}}catch(error){{showFailure(error.message||'Unexpected request error.')}}finally{{buttons.forEach(b=>b.disabled=false)}}}}
      buttons.forEach(button=>button.addEventListener('click',()=>runCase(button.dataset.scenario)));
      </script></body></html>""")


@app.post("/api/scenarios/{scenario}")
async def scenario_endpoint(scenario: str):
    return await run_scenario(scenario)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("attack_lab.app:app", host="127.0.0.1", port=8010, reload=False)
