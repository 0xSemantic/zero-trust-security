"""Policy engine and tamper-evident evidence helpers for the Zero Trust module."""
import hashlib
import json
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class AccessContext:
    user_active: bool
    user_role: str
    mfa_verified: bool
    device_managed: bool
    device_compliant: bool
    device_risk: int
    network: str
    resource_sensitivity: str
    allowed_roles: tuple[str, ...]
    require_managed: bool = False
    require_compliant: bool = True
    require_mfa: bool = False
    maximum_risk: int = 74
    allowed_networks: tuple[str, ...] = ("Corporate", "Home", "Public Wi-Fi", "Foreign / anomalous")


@dataclass(frozen=True)
class Decision:
    outcome: str
    risk: int
    reasons: tuple[str, ...]
    controls: tuple[str, ...]


def evaluate(context: AccessContext) -> Decision:
    """Deterministic deny-by-default policy decision with explainable signals."""
    risk = max(0, min(100, int(context.device_risk)))
    reasons, controls = [], []
    if not context.user_active:
        return Decision("DENY", 100, ("Identity is disabled",), ("Identity lifecycle",))
    if context.user_role not in context.allowed_roles:
        return Decision("DENY", max(risk, 80), ("Role is not authorized for this resource",), ("Least privilege",))
    if context.network not in context.allowed_networks:
        return Decision("DENY", max(risk, 78), ("Current network is prohibited by resource policy",), ("Network policy",))
    if not context.device_managed:
        risk += 28; reasons.append("Unmanaged device"); controls.append("Device inventory")
    if not context.device_compliant:
        risk += 35; reasons.append("Device posture failed"); controls.append("Endpoint compliance")
    if context.require_managed and not context.device_managed:
        return Decision("DENY", min(risk + 20, 100), tuple(reasons + ["Resource policy requires an organisation-managed device"]), tuple(dict.fromkeys(controls + ["Managed-device policy"])))
    if context.require_compliant and not context.device_compliant:
        return Decision("DENY", min(risk, 100), tuple(reasons + ["Resource policy requires a compliant device"]), tuple(dict.fromkeys(controls)))
    if context.network == "Public Wi-Fi":
        risk += 18; reasons.append("Untrusted network context"); controls.append("Context-aware access")
    elif context.network == "Foreign / anomalous":
        risk += 38; reasons.append("Anomalous network location"); controls.append("Threat intelligence")
    if context.resource_sensitivity == "Restricted":
        risk += 18; controls.append("Sensitive-data policy")
        if not context.device_managed or not context.device_compliant:
            return Decision("DENY", min(risk, 100), tuple(reasons + ["Restricted data requires a compliant managed device"]), tuple(dict.fromkeys(controls)))
    risk = min(risk, 100)
    if risk > context.maximum_risk:
        return Decision("DENY", risk, tuple(reasons + [f"Risk exceeds resource limit of {context.maximum_risk}"]), tuple(dict.fromkeys(controls)))
    if not context.mfa_verified and (context.require_mfa or risk >= 25):
        if not context.mfa_verified: reasons.append("Fresh MFA verification required")
        return Decision("STEP_UP", risk, tuple(reasons or ["Sensitive access requires stronger assurance"]), tuple(dict.fromkeys(controls + ["Phishing-resistant MFA simulation"])))
    return Decision("ALLOW", risk, tuple(reasons or ["Identity, device, resource and context satisfy policy"]), tuple(dict.fromkeys(controls + ["Per-session authorization"])))


def evidence_hash(previous_hash, event):
    canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((previous_hash + canonical).encode()).hexdigest()


def verify_chain(rows):
    previous = "GENESIS"
    for row in rows:
        event = {key: row[key] for key in ("timestamp", "actor", "resource", "outcome", "risk", "reason")}
        expected = evidence_hash(previous, event)
        if row["previous_hash"] != previous or row["event_hash"] != expected:
            return False
        previous = row["event_hash"]
    return True
