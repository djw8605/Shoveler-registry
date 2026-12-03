"""The admin dashboard: approve/reject/delete, disable/re-enable/delete, registration tokens."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import portal.main as main_mod
from helpers import (
    kid_for,
    new_key,
    registration_body,
    seed_client,
    seed_pending,
    seed_report,
    seed_token,
    shared_key,
)
from portal import db, tokens
from portal.auth import UserInfo

CAROL = "http://cilogon.org/serverA/users/30000"
ADMIN_GROUPS = ("shoveler-admins",)  # conftest's ADMIN_GROUP


def _as_admin(monkeypatch):
    monkeypatch.setattr(
        main_mod, "current_user", lambda s: UserInfo(CAROL, "carol@x.org", "Carol", ADMIN_GROUPS)
    )


def _csrf(client):
    return re.search(r'name="csrf_token" value="([^"]+)"', client.get("/dashboard").text).group(1)


def _client(settings, client_id):
    conn = db.connect(settings.db_path)
    try:
        return db.get_client(conn, client_id)
    finally:
        conn.close()


def test_dashboard_lists_everything(client, settings, monkeypatch):
    seed_client(settings, "shoveler-neb1", site="nebraska", owner_email="alice@unl.edu")
    seed_client(settings, "shoveler-wis1", site="wisconsin")
    seed_pending(settings, "shoveler-pend1", client_name="shoveler@xrd9.unl.edu")
    _as_admin(monkeypatch)
    page = client.get("/dashboard").text
    assert "Awaiting approval (1)" in page
    assert "shoveler-pend1" in page and "shoveler@xrd9.unl.edu" in page and "192.0.2.7" in page
    assert "shoveler-neb1" in page and "shoveler-wis1" in page and "alice@unl.edu" in page
    # The pending one shows how long it has waited and a shortened key
    # thumbprint; each approved one its host in the Health table.
    assert "Registered" in page and " ago</time>" in page
    assert kid_for(shared_key())[:12] in page and ">shoveler</span>" in page
    # Seed tokens show as used, with the client they created.
    assert ">used<" in page and "&rarr; shoveler-neb1" in page
    # Known sites are offered when typing a site label.
    assert '<option value="nebraska">' in page and '<option value="wisconsin">' in page


def test_pending_card_says_when_nothing_waits(client, settings, monkeypatch):
    _as_admin(monkeypatch)
    page = client.get("/dashboard").text
    assert "Awaiting approval (" not in page and "Nothing awaiting approval." in page


def test_approve_labels_site_and_records_approver(client, settings, monkeypatch):
    seed_pending(settings, "shoveler-pend1")
    _as_admin(monkeypatch)
    resp = client.post(
        "/pending/shoveler-pend1/approve",
        data={"site": "  brand-new-site ", "csrf_token": _csrf(client)},
    )
    assert "Approved shoveler-pend1 as brand-new-site; it can now get tokens." in resp.text
    row = _client(settings, "shoveler-pend1")
    assert (row["pending"], row["site"], row["owner_sub"], row["owner_email"]) == (
        0, "brand-new-site", CAROL, "carol@x.org"
    )


def test_approve_needs_a_site(client, settings, monkeypatch):
    seed_pending(settings, "shoveler-pend1")
    _as_admin(monkeypatch)
    for site in ("   ", "x" * 101):
        resp = client.post(
            "/pending/shoveler-pend1/approve", data={"site": site, "csrf_token": _csrf(client)}
        )
        assert "Enter a site name to approve into." in resp.text
    assert _client(settings, "shoveler-pend1")["pending"] == 1


def test_approve_twice_is_harmless(client, settings, monkeypatch):
    seed_pending(settings, "shoveler-pend1")
    _as_admin(monkeypatch)
    csrf = _csrf(client)
    client.post("/pending/shoveler-pend1/approve", data={"site": "nebraska", "csrf_token": csrf})
    resp = client.post("/pending/shoveler-pend1/approve", data={"site": "wisconsin", "csrf_token": csrf})
    assert "That shoveler is no longer pending:" in resp.text
    assert _client(settings, "shoveler-pend1")["site"] == "nebraska"


def test_reject_keeps_the_key_refused(client, settings, monkeypatch):
    key = seed_pending(settings, "shoveler-pend1")
    _as_admin(monkeypatch)
    csrf = _csrf(client)
    resp = client.post("/pending/shoveler-pend1/reject", data={"csrf_token": csrf})
    assert "Blocked the key of shoveler-pend1." in resp.text
    assert "Nothing awaiting approval." in resp.text and "Blocked keys (1)" in resp.text
    # Its way back is named for what it does to the key.
    assert '>Unblock<span class="sr-only"> shoveler-pend1</span>' in resp.text
    assert "/pending/shoveler-pend1/delete" in resp.text
    row = _client(settings, "shoveler-pend1")
    assert (row["pending"], row["disabled"], row["disabled_reason"]) == (1, 1, "rejected")

    # Registering again with the same key gets the rejected client back, not
    # a new pending one, and it can't be approved or rejected again.
    again = client.post("/register", json=registration_body(key))
    assert again.json()["client_id"] == "shoveler-pend1"
    assert "Nothing awaiting approval." in client.get("/dashboard").text
    resp = client.post("/pending/shoveler-pend1/approve", data={"site": "nebraska", "csrf_token": csrf})
    assert "That shoveler is no longer pending:" in resp.text
    resp = client.post("/pending/shoveler-pend1/reject", data={"csrf_token": csrf})
    assert "That shoveler is no longer pending:" in resp.text
    assert _client(settings, "shoveler-pend1")["site"] is None


def test_delete_pending_or_rejected_registration(client, settings, monkeypatch):
    seed_pending(settings, "shoveler-pend1")
    key = seed_pending(settings, "shoveler-pend2", key=new_key())
    _as_admin(monkeypatch)
    csrf = _csrf(client)
    resp = client.post("/pending/shoveler-pend1/delete", data={"csrf_token": csrf})
    assert "Forgot shoveler-pend1; it may register again." in resp.text
    assert _client(settings, "shoveler-pend1") is None

    client.post("/pending/shoveler-pend2/reject", data={"csrf_token": csrf})
    resp = client.post("/pending/shoveler-pend2/delete", data={"csrf_token": csrf})
    assert "Unblocked the key of shoveler-pend2; it may register again." in resp.text
    assert _client(settings, "shoveler-pend2") is None
    assert "Blocked keys (" not in resp.text
    # Forgotten: the same key registers afresh and waits for approval again.
    new_id = client.post("/register", json=registration_body(key)).json()["client_id"]
    assert new_id != "shoveler-pend2" and _client(settings, new_id)["disabled"] == 0
    assert "Awaiting approval (1)" in client.get("/dashboard").text

    resp = client.post("/pending/shoveler-pend1/delete", data={"csrf_token": csrf})
    assert "That shoveler is no longer pending:" in resp.text


def test_only_a_disabled_shoveler_can_be_deleted(client, settings, monkeypatch):
    seed_client(settings, "shoveler-neb1")
    now = datetime.now(timezone.utc)
    seed_report(settings, "shoveler-neb1", now, started_at=now - timedelta(hours=1))
    _as_admin(monkeypatch)
    csrf = _csrf(client)
    assert "/credentials/shoveler-neb1/delete" not in client.get("/dashboard").text
    resp = client.post("/credentials/shoveler-neb1/delete", data={"csrf_token": csrf})
    assert "Only a disabled shoveler can be deleted." in resp.text
    assert _client(settings, "shoveler-neb1") is not None
    # Nor a pending registration, through this route.
    seed_pending(settings, "shoveler-pend1", key=new_key())
    client.post("/credentials/shoveler-pend1/delete", data={"csrf_token": csrf})
    assert _client(settings, "shoveler-pend1") is not None

    client.post("/credentials/shoveler-neb1/disable", data={"csrf_token": csrf})
    page = client.get("/shovelers/shoveler-neb1").text
    assert "/credentials/shoveler-neb1/delete" in page
    # A disabled shoveler says so at the top, with the way back.
    assert "Disabled by an admin." in page and "its reports are refused" in page
    assert page.index("Disabled by an admin.") < page.index("/credentials/shoveler-neb1/enable")
    assert page.count("/credentials/shoveler-neb1/enable") == 1
    resp = client.post("/credentials/shoveler-neb1/delete", data={"csrf_token": csrf})
    assert resp.url.path == "/dashboard"
    assert "(shoveler-neb1) and its health reports." in resp.text
    assert _client(settings, "shoveler-neb1") is None
    conn = db.connect(settings.db_path)
    try:
        assert db.latest_report(conn, "shoveler-neb1") is None
    finally:
        conn.close()


def test_confirm_questions_survive_quotes_in_a_site(client, settings, monkeypatch):
    # The question is an escaped attribute, never spliced into a JS string:
    # a quote in an admin-typed site must not break the handler (the form
    # would then submit without asking) or run as script.
    site = "St. Mary's'); alert(1); ('"
    seed_client(settings, "shoveler-neb1", site=site)
    seed_client(settings, "shoveler-off", site=site, key=new_key())
    conn = db.connect(settings.db_path)
    try:
        db.disable_client(conn, "shoveler-off", "disabled-by-admin")
    finally:
        conn.close()
    _as_admin(monkeypatch)
    pages = [client.get(p).text for p in
             ("/dashboard", "/shovelers/shoveler-neb1", "/shovelers/shoveler-off")]
    for page in pages:
        assert "confirm('" not in page
        handlers = re.findall(r'onsubmit="([^"]*)"', page)
        assert handlers and all("St. Mary" not in h for h in handlers)
    assert 'data-confirm="Disable St. Mary&#39;s&#39;); alert(1); (&#39; (shoveler-neb1)?' in pages[1]
    # The dashboard lists the disabled one, and Re-enable asks too.
    assert 'data-confirm="Re-enable St. Mary&#39;s' in pages[0]
    assert 'data-confirm="Delete St. Mary&#39;s' in pages[0] and 'data-confirm="Delete St. Mary&#39;s' in pages[2]


def test_disable_and_reenable_any_shoveler(client, settings, monkeypatch):
    seed_client(settings, "shoveler-neb1", owner_sub="someone-else")
    _as_admin(monkeypatch)
    csrf = _csrf(client)
    resp = client.post("/credentials/shoveler-neb1/disable", data={"csrf_token": csrf})
    assert "(shoveler-neb1); it gets no more tokens." in resp.text
    row = _client(settings, "shoveler-neb1")
    assert (row["disabled"], row["disabled_reason"]) == (1, "disabled-by-admin")
    assert "/credentials/shoveler-neb1/enable" in resp.text

    resp = client.post("/credentials/shoveler-neb1/enable", data={"csrf_token": csrf})
    assert "(shoveler-neb1); it can get tokens again." in resp.text
    assert _client(settings, "shoveler-neb1")["disabled"] == 0


def test_idle_shoveler_can_be_reenabled(client, settings, monkeypatch):
    seed_client(settings, "shoveler-neb1")
    conn = db.connect(settings.db_path)
    try:
        db.disable_client(conn, "shoveler-neb1", "idle")
    finally:
        conn.close()
    _as_admin(monkeypatch)
    client.post("/credentials/shoveler-neb1/enable", data={"csrf_token": _csrf(client)})
    assert _client(settings, "shoveler-neb1")["disabled"] == 0


def test_pending_shoveler_cannot_be_disabled_or_enabled(client, settings, monkeypatch):
    seed_pending(settings, "shoveler-pend1")
    _as_admin(monkeypatch)
    csrf = _csrf(client)
    assert "No such shoveler." in client.post(
        "/credentials/shoveler-pend1/disable", data={"csrf_token": csrf}
    ).text
    assert "isn&#39;t disabled" in client.post(
        "/credentials/shoveler-pend1/enable", data={"csrf_token": csrf}
    ).text
    assert _client(settings, "shoveler-pend1")["pending"] == 1


def test_create_token_needs_a_site(client, settings, monkeypatch):
    _as_admin(monkeypatch)
    resp = client.post("/registration-tokens", data={"site": " ", "csrf_token": _csrf(client)})
    assert "Enter a site name for the token." in resp.text
    assert 'id="token"' not in resp.text


def test_revoke_unused_token(client, settings, monkeypatch):
    token = seed_token(settings, site="nebraska")
    token_hash = tokens.hash_registration_token(token)
    _as_admin(monkeypatch)
    page = client.get("/dashboard").text
    assert ">unused<" in page and f"/registration-tokens/{token_hash}/revoke" in page
    resp = client.post(f"/registration-tokens/{token_hash}/revoke", data={"csrf_token": _csrf(client)})
    assert "Registration token revoked." in resp.text and ">revoked<" in resp.text
    again = client.post(f"/registration-tokens/{token_hash}/revoke", data={"csrf_token": _csrf(client)})
    assert "That token was already used or revoked." in again.text


def test_posts_require_csrf(client, settings, monkeypatch):
    seed_pending(settings, "shoveler-pend1")
    seed_client(settings, "shoveler-neb1")
    _as_admin(monkeypatch)
    client.get("/dashboard")
    for path, form in [
        ("/pending/shoveler-pend1/approve", {"site": "nebraska"}),
        ("/pending/shoveler-pend1/reject", {}),
        ("/pending/shoveler-pend1/delete", {}),
        ("/registration-tokens", {"site": "nebraska"}),
        ("/credentials/shoveler-neb1/disable", {}),
        ("/credentials/shoveler-neb1/delete", {}),
    ]:
        resp = client.post(path, data=dict(form, csrf_token="bad"))
        assert "This page was out of date, so nothing changed." in resp.text, path
    assert _client(settings, "shoveler-pend1")["pending"] == 1
    assert _client(settings, "shoveler-neb1")["disabled"] == 0


def _traffic(settings, client_id, *, minutes=30, per_min=600, published=True, queue=0):
    """A report a minute for the last ``minutes`` from one running process."""
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=2)
    for m in range(minutes, -1, -1):
        n = (120 - m) * per_min
        seed_report(settings, client_id, now - timedelta(minutes=m), started_at=start,
                    packets_received=n, messages_published=n if published else 0,
                    validations_failed=0, rabbitmq_reconnects=0, queue_size=queue)


def _health_rows(page):
    """(status label, site) per Health-card row, in display order."""
    card = page.split(">Health<", 1)[1].split("Registration tokens", 1)[0]
    return re.findall(r'</span>([A-Z][a-z ]+)\s*</span>.*?<a href="/shovelers/[^>]*>([^<]+)</a>',
                      card, re.S)


def test_dashboard_health_card(client, settings, monkeypatch):
    seed_client(settings, "shoveler-ok", site="nebraska", client_name="shoveler@xrd1.unl.edu")
    seed_client(settings, "shoveler-stuck", site="wisconsin")
    seed_client(settings, "shoveler-quiet", site="caltech")
    seed_client(settings, "shoveler-new", site="fnal")
    seed_client(settings, "shoveler-off", site="purdue")
    _traffic(settings, "shoveler-ok", per_min=120)
    _traffic(settings, "shoveler-stuck", published=False, queue=4321)
    _traffic(settings, "shoveler-quiet", per_min=0)
    _traffic(settings, "shoveler-off")
    conn = db.connect(settings.db_path)
    try:
        db.disable_client(conn, "shoveler-off", "disabled-by-admin")
    finally:
        conn.close()
    _as_admin(monkeypatch)
    page = client.get("/dashboard").text
    # Worst first; a disabled shoveler isn't expected to report, so it's left out.
    assert _health_rows(page) == [
        ("Not publishing", "wisconsin"),
        ("No packets", "caltech"),
        ("Healthy", "nebraska"),
        ("Never reported", "fnal"),
    ]
    assert "1 disabled shoveler not shown;" in page
    # The why and since when, in the row (not only in a tooltip).
    assert "Nothing published since " in page and "No packets received since " in page
    assert "4,321" in page                      # the stuck one's queue
    assert ">2.0<" in page                      # 120 packets/min
    assert "xrd1.unl.edu<" in page              # host, without "shoveler@"
    # A 24 h strip per shoveler that has reported, described for screen readers.
    assert page.count('role="img" aria-label="') == 3
    assert "Not publishing from " in page
    assert "uPlot" not in page and "Updated " in page
    assert 'href="/shovelers/shoveler-ok"' in page


def test_health_card_says_when_there_are_no_shovelers(client, settings, monkeypatch):
    _as_admin(monkeypatch)
    page = client.get("/dashboard").text
    assert ">Health<" in page and "No shovelers yet." in page
    assert "Disabled shovelers" not in page


def test_shoveler_page(client, settings, monkeypatch):
    seed_client(settings, "shoveler-stuck", site="wisconsin", owner_email="w@wisc.edu",
                client_name="shoveler@xrd.wisc.edu")
    _traffic(settings, "shoveler-stuck", published=False, queue=4321)
    _as_admin(monkeypatch)
    page = client.get("/shovelers/shoveler-stuck").text
    assert re.search(r"<h1[^>]*>wisconsin</h1>", page) and "xrd.wisc.edu ·" in page
    # How long ago it last reported, up by the name.
    assert re.search(r"Last report <time datetime=\"[^\"]+\"[^>]*>\d+ s ago</time>", page)
    assert "Not publishing" in page and "Nothing published since " in page
    assert "Check that the shoveler can reach RabbitMQ" in page
    assert "4,321" in page and "w@wisc.edu" in page and "v1.5.0" in page
    assert 'data-refresh="60"' in page and "/static/js/refresh.js" in page
    # 96 tracker blocks for 24 h, the changes in words, and the chart data.
    assert page.count('title="') >= 96 and 'aria-label="Changes"' in page
    assert 'id="series"' in page and 'data-chart="throughput"' in page
    assert "Hourly figures, last 24 hours" in page
    assert '/credentials/shoveler-stuck/disable' in page


def test_shoveler_page_chart_range(client, settings, monkeypatch):
    seed_client(settings, "shoveler-ok")
    _traffic(settings, "shoveler-ok", minutes=180)
    _as_admin(monkeypatch)
    page = client.get("/shovelers/shoveler-ok?hours=2").text
    assert "Hourly figures, last 2 hours" in page
    assert 'href="?hours=2" aria-current="true"' in page
    series = json.loads(re.search(r'id="series">(.*?)</script>', page).group(1))
    assert series["t"][-1] - series["t"][0] == 2 * 3600
    # Anything else falls back to the whole window.
    for bad in ("5", "x", "-2"):
        assert "Hourly figures, last 24 hours" in client.get(
            f"/shovelers/shoveler-ok?hours={bad}").text


def test_shoveler_page_without_reports(client, settings, monkeypatch):
    seed_client(settings, "shoveler-new", site="fnal")
    _as_admin(monkeypatch)
    page = client.get("/shovelers/shoveler-new").text
    assert "Never reported." in page and "No reports yet" in page
    assert '<code class="font-mono text-xs">amqp.oauth.report_health</code>' in page
    assert 'data-chart=' not in page and "uPlot" not in page


def test_shoveler_page_last_report_when_quiet(client, settings, monkeypatch):
    seed_client(settings, "shoveler-quiet")
    now = datetime.now(timezone.utc)
    seed_report(settings, "shoveler-quiet", now - timedelta(hours=3),
                started_at=now - timedelta(hours=5), packets_received=1,
                messages_published=1, queue_size=0)
    _as_admin(monkeypatch)
    page = client.get("/shovelers/shoveler-quiet").text
    assert re.search(r"Last report <time[^>]*>3 h ago</time>", page)


def test_shoveler_page_flags_an_expired_token(client, settings, monkeypatch):
    seed_client(settings, "shoveler-stuck")
    _traffic(settings, "shoveler-stuck", published=False)
    conn = db.connect(settings.db_path)
    try:
        conn.execute(
            "UPDATE clients SET last_used_at = ? WHERE client_id = 'shoveler-stuck'",
            (db.to_iso(datetime.now(timezone.utc) - timedelta(hours=6)),),
        )
    finally:
        conn.close()
    _as_admin(monkeypatch)
    assert "Its newest token from this registry expired at " in client.get(
        "/shovelers/shoveler-stuck").text


def test_disable_from_the_shoveler_page_returns_there(client, settings, monkeypatch):
    seed_client(settings, "shoveler-neb1")
    _as_admin(monkeypatch)
    csrf = _csrf(client)
    resp = client.post("/credentials/shoveler-neb1/disable",
                       data={"csrf_token": csrf, "next": "/shovelers/shoveler-neb1"})
    assert resp.url.path == "/shovelers/shoveler-neb1"
    assert "(shoveler-neb1); it gets no more tokens." in resp.text
    # Only back to that shoveler's own page, never elsewhere.
    resp = client.post("/credentials/shoveler-neb1/enable",
                       data={"csrf_token": csrf, "next": "https://evil.example/"})
    assert resp.url.path == "/dashboard"


def test_shoveler_page_unknown_or_pending(client, settings, monkeypatch):
    seed_pending(settings, "shoveler-pend1")
    _as_admin(monkeypatch)
    for cid in ("shoveler-nope", "shoveler-pend1"):
        resp = client.get(f"/shovelers/{cid}")
        assert resp.url.path == "/dashboard" and "No such shoveler." in resp.text


def test_buttons_and_questions_follow_the_action(client, settings, monkeypatch):
    seed_client(settings, "shoveler-neb1", site="nebraska")
    seed_client(settings, "shoveler-off", site="wisconsin", key=new_key())
    seed_pending(settings, "shoveler-pend1", key=new_key())
    conn = db.connect(settings.db_path)
    try:
        db.disable_client(conn, "shoveler-off", "disabled-by-admin")
    finally:
        conn.close()
    _as_admin(monkeypatch)
    page = client.get("/dashboard").text
    # Approve comes before Block key (reading, tab and phone order).
    assert page.index(">Approve<") < page.index(">Block key<")
    # Forgetting a request asks nothing; unblocking and re-enabling ask first.
    forget = re.search(r'<form[^>]*action="/pending/shoveler-pend1/delete"[^>]*>', page).group(0)
    assert "data-confirm" not in forget
    assert 'data-confirm="Re-enable wisconsin (shoveler-off)?' in page
    # Delete is filled red wherever it stands; Disable is not on the dashboard.
    assert "/credentials/shoveler-neb1/disable" not in page
    dash_delete = re.search(r'<button[^>]*>Delete<', page).group(0)
    page_delete = re.search(r'<button[^>]*>Delete<', client.get("/shovelers/shoveler-off").text).group(0)
    assert "bg-red-600" in dash_delete and dash_delete == page_delete


def test_dashboard_lists_disabled_shovelers_apart(client, settings, monkeypatch):
    seed_client(settings, "shoveler-neb1", site="nebraska")
    seed_client(settings, "shoveler-off", site="wisconsin", key=new_key())
    conn = db.connect(settings.db_path)
    try:
        db.disable_client(conn, "shoveler-off", "idle")
    finally:
        conn.close()
    _as_admin(monkeypatch)
    page = client.get("/dashboard").text
    health = page.split(">Health<", 1)[1].split("Disabled shovelers (1)", 1)
    assert len(health) == 2
    # The Health rows carry the client_id (copyable, above the row's link).
    assert "shoveler-neb1" in health[0] and "shoveler-off" not in health[0]
    assert '<span class="relative z-10 cursor-text break-all font-mono">shoveler-neb1</span>' in health[0]
    assert "disabled after going idle" in health[1]
    # The dashboard refreshes itself, pausably.
    assert 'data-refresh="60"' in page and "/static/js/refresh.js" in page


def test_disabled_shoveler_page_shows_no_health(client, settings, monkeypatch):
    seed_client(settings, "shoveler-off", site="wisconsin")
    now = datetime.now(timezone.utc)
    seed_report(settings, "shoveler-off", now - timedelta(minutes=1), started_at=now - timedelta(hours=1),
                packets_received=10, messages_published=10, validations_failed=0,
                rabbitmq_reconnects=0, queue_size=0)
    conn = db.connect(settings.db_path)
    try:
        db.disable_client(conn, "shoveler-off", "disabled-by-admin")
    finally:
        conn.close()
    _as_admin(monkeypatch)
    page = client.get("/shovelers/shoveler-off").text
    head = page.split("<h1", 1)[1].split("</h1>", 1)[1].split("Last report", 1)[0]
    assert ">disabled<" in head and "Healthy" not in head
    # Nothing on it changes, so it doesn't reload itself.
    assert "data-refresh" not in page


def test_flash_names_the_site_and_links_to_it(client, settings, monkeypatch):
    seed_pending(settings, "shoveler-pend1")
    _as_admin(monkeypatch)
    page = client.get("/dashboard").text
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    resp = client.post("/pending/shoveler-pend1/approve", data={"csrf_token": csrf, "site": "nebraska"})
    assert "Approved shoveler-pend1 as nebraska" in resp.text
    assert '<a href="/shovelers/shoveler-pend1" class="link">Open nebraska</a>' in resp.text
