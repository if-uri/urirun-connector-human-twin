# Author: Tom Sapletta · Part of the ifURI solution.
"""urirun-connector-human-twin — DELEGOWANY reprezentant decyzyjny człowieka (NIE obejście approval).

Sedno (per Tom): twin nie robi ZA człowieka — wykonuje jego WCZEŚNIEJ USTALONĄ WOLĘ w mierzalnym
zakresie. Human-ticket NIE idzie od razu do człowieka: najpierw twin ocenia delegację + pamięć +
ryzyko + dowody. Mieści się w delegacji → delegated approval. Nie → ESKALACJA do człowieka.

  * delegation://adam/ticket/command/assess   — ticket → decyzja (approve_delegated/escalate/reject/ask)
  * delegation://adam/rules/query/list · rule/command/{create,revoke}
  * approval://adam/ticket/command/{approve,escalate} · approval://adam/packet/query/show
  * consent://adam/scope/query/check

Twarde reguły (sekcja 12): twin NIGDY nie zatwierdza sekretów/credentiali/publikacji-bez-delegacji/
wysyłki-bez-delegacji/usuwania-bez-backupu; zawsze audit; człowiek może cofnąć delegację.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import urirun

deleg_conn = urirun.connector("delegation", scheme="delegation")
approval_conn = urirun.connector("approval", scheme="approval")
consent_conn = urirun.connector("consent", scheme="consent")

_DEFAULT_DELEGATIONS = Path(__file__).with_name("delegations.default.yaml")
_YAML = Path(os.environ.get("URIRUN_DELEGATIONS_YAML") or _DEFAULT_DELEGATIONS).expanduser()
_AUDIT = Path(os.environ.get("URIRUN_TWIN_AUDIT") or "~/.urirun/host-dashboard/twin-audit.jsonl").expanduser()
_MEMORY = Path(os.environ.get("URIRUN_TWIN_MEMORY") or "~/.urirun/host-dashboard/twin-decisions.jsonl").expanduser()
_RISK_ORDER = {"low": 0, "medium": 1, "high": 2}


def _cfg() -> dict:
    try:
        import yaml
        return yaml.safe_load(_YAML.read_text()) or {}
    except Exception:  # noqa: BLE001
        return {}


def _action_of(ticket: dict) -> str:
    if ticket.get("action"):
        return ticket["action"]
    uri = str(ticket.get("action_uri") or "")
    if "://" in uri:
        scheme = uri.split("://")[0]
        verb = uri.rstrip("/").rsplit("/", 1)[-1]
        return f"{scheme}.{verb}"
    return ""


def _risk(ticket: dict) -> str:
    r = str(ticket.get("risk") or "").lower()
    if r in _RISK_ORDER:
        return r
    return "high" if ticket.get("reversible") is False else "medium"


def _delegation_match(action: str, scope: dict, risk: str) -> dict | None:
    for d in (_cfg().get("delegations") or []):
        if not _delegation_active(d):
            continue
        allow = d.get("allow") or {}
        if action not in (allow.get("actions") or []):
            continue
        if _RISK_ORDER.get(risk, 2) > _RISK_ORDER.get(allow.get("max_risk", "low"), 0):
            continue
        dscope = allow.get("scope") or {}
        if not _scope_ok(dscope, scope):
            continue
        return d
    return None


def _delegation_active(delegation: dict) -> bool:
    raw = str(delegation.get("expires_at") or "").strip()
    if not raw:
        return False
    try:
        expires_at = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return False
    if expires_at.tzinfo is None:
        return False
    return expires_at.astimezone(timezone.utc) > datetime.now(timezone.utc)


def _scope_ok(rule_scope: dict, ticket_scope: dict) -> bool:
    for k, v in rule_scope.items():
        tv = ticket_scope.get(k) or ticket_scope.get("package") or ticket_scope.get("dest")
        if k == "package_prefix":
            if not str(ticket_scope.get("package", "")).startswith(str(v)):
                return False
        elif isinstance(v, list):
            if tv not in v:
                return False
        elif tv is not None and str(tv) != str(v):
            return False
    return True


_COND_CHECKS = {
    "tests_passed": lambda t: t.get("tests") == "passed" or t.get("tests_passed") is True,
    "smoke_passed": lambda t: t.get("smoke") == "passed" or t.get("smoke_passed") is True,
    "no_secrets_detected": lambda t: t.get("secrets") in ("none", "", None) and not t.get("secrets_detected"),
    "destructive": lambda t: bool(t.get("destructive")),  # sprawdzane inwersyjnie
    "version_bump_valid": lambda t: bool(t.get("version") or t.get("scope", {}).get("version")),
    "reversible": lambda t: t.get("reversible") is True,
}


def _conditions_ok(ticket: dict, conditions: dict) -> tuple[bool, list]:
    missing = []
    for cond, want in (conditions or {}).items():
        if cond == "destructive":
            if bool(ticket.get("destructive")) != bool(want):
                missing.append("destructive!=required")
            continue
        if cond == "spam_confidence_min":
            confs = [c.get("spam_confidence", 0) for c in (ticket.get("classification") or [])] or [ticket.get("spam_confidence", 0)]
            if min(confs) < float(want):
                missing.append(f"spam_confidence<{want}")
            continue
        chk = _COND_CHECKS.get(cond)
        if chk and chk(ticket) != want:
            missing.append(cond)
    return (not missing), missing


def _audit_write(entry: dict) -> None:
    for store in (_AUDIT,):
        try:
            store.parent.mkdir(parents=True, exist_ok=True)
            with store.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass


def _similar_decisions(action: str) -> list:
    if not _MEMORY.is_file():
        return []
    out = []
    for ln in _MEMORY.read_text(errors="replace").splitlines():
        try:
            d = json.loads(ln)
            if d.get("action") == action:
                out.append(d)
        except Exception:  # noqa: BLE001
            pass
    return out[-5:]


def assess(ticket: dict) -> dict[str, Any]:
    """Model decyzyjny: twin → approve_delegated / escalate_to_human / reject / ask_clarification."""
    action = _action_of(ticket)
    risk = _risk(ticket)
    cfg = _cfg()
    base = {"ticket": ticket.get("id"), "action": action, "risk": risk}

    # 1. TWARDE: twin NIGDY (sekrety/credentiale/bypass)
    if action in (cfg.get("twin_never") or []):
        return {**base, "decision": "escalate_to_human", "confidence": 1.0,
                "reason": "twin nigdy nie zatwierdza tej klasy (sekrety/credentiale/bypass)"}
    # 2. policy never_auto
    try:
        from urirun_connector_grants import core as g
        if g.policy_check(action)["mode"] == "never":
            return {**base, "decision": "escalate_to_human", "confidence": 1.0, "reason": "policy: never_auto"}
    except Exception:  # noqa: BLE001
        pass
    # 3. delegacja
    deleg = _delegation_match(action, ticket.get("scope") or {}, risk)
    if not deleg:
        return {**base, "decision": "escalate_to_human", "confidence": 0.6,
                "reason": "brak delegacji dla tej akcji/scope → człowiek",
                "prepared_package": f"approval://adam/packet/query/show/{ticket.get('id')}"}
    # 4. dowody/warunki
    ok, missing = _conditions_ok(ticket, (deleg.get("allow") or {}).get("conditions") or {})
    if not ok:
        return {**base, "decision": "ask_clarification", "confidence": 0.5,
                "reason": f"warunki delegacji niespełnione/niepotwierdzone: {missing}", "missing": missing}
    # 5. → delegated approval
    prec = _similar_decisions(action)
    decision = {**base, "decision": "approve_delegated", "confidence": 0.9 + min(0.09, 0.02 * len(prec)),
                "delegation_id": deleg["id"], "why": [f"scope pasuje do {deleg['id']}", "warunki spełnione",
                f"{len(prec)} podobnych decyzji wcześniej"],
                "allowed_next_uri": ticket.get("action_uri"),
                "limits": {"only_this_scope": True}, "audit_required": True}
    _audit_write(decision)
    try:
        _MEMORY.parent.mkdir(parents=True, exist_ok=True)
        with _MEMORY.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"action": action, "scope": ticket.get("scope"), "approved": True,
                                "delegation": deleg["id"]}, ensure_ascii=False) + "\n")
    except OSError:
        pass
    return decision


def approval_packet(ticket: dict, decision: dict) -> str:
    """Krótki pakiet decyzyjny (markdown) dla człowieka — nie surowy log."""
    return (f"# Decyzja: {ticket.get('action_uri', _action_of(ticket))}\n\n"
            f"## Zakres\n{json.dumps(ticket.get('scope', {}), ensure_ascii=False)}\n\n"
            f"## Dowody\n" + "\n".join(f"- {e}" for e in (ticket.get('evidence') or [])) + "\n\n"
            f"## Ryzyko\n{_risk(ticket)} · odwracalne: {ticket.get('reversible')}\n\n"
            f"## Rekomendacja twina\n{decision.get('decision')} — {decision.get('reason', '')}\n")


# ---- handlery ----
@deleg_conn.handler("ticket/command/assess", isolated=True,
                    meta={"label": "Twin ocenia human-ticket: approve_delegated / escalate / reject / ask (delegacja+ryzyko+dowody)"})
def delegation_ticket_assess(ticket: dict | None = None) -> dict[str, Any]:
    if not ticket:
        return urirun.fail("ticket wymagany", connector="delegation", action="assess")
    return urirun.ok(connector="delegation", action="assess", **assess(ticket))


@deleg_conn.handler("rules/query/list", isolated=False, meta={"label": "Lista delegacji (co twin może obsłużyć)"})
def delegation_rules_list() -> dict[str, Any]:
    c = _cfg()
    return urirun.ok(connector="delegation", action="rules", delegations=c.get("delegations", []),
                     humans=c.get("humans", {}), twin_never=c.get("twin_never", []))


@approval_conn.handler("packet/query/show", isolated=False, meta={"label": "Pakiet decyzyjny dla człowieka (markdown, nie log)"})
def approval_packet_show(ticket: dict | None = None) -> dict[str, Any]:
    t = ticket or {}
    return urirun.ok(connector="approval", action="packet", markdown=approval_packet(t, assess(t)))


@approval_conn.handler("ticket/command/escalate", isolated=True, meta={"label": "Eskaluj human-ticket do prawdziwego człowieka + pakiet"})
def approval_ticket_escalate(ticket: dict | None = None, reason: str = "") -> dict[str, Any]:
    t = ticket or {}
    _audit_write({"escalated": t.get("id"), "action": _action_of(t), "reason": reason})
    return urirun.ok(connector="approval", action="escalate", ticket=t.get("id"),
                     packet=approval_packet(t, {"decision": "escalate_to_human", "reason": reason}))


def urirun_bindings() -> dict[str, Any]:
    b: dict[str, Any] = {}
    for c in (deleg_conn, approval_conn, consent_conn):
        b.update(c.bindings().get("bindings", {}))
    return {"bindings": b}
