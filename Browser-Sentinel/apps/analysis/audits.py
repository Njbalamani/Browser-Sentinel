import ipaddress

from apps.analysis.models import AuditLog

SENSITIVE_KEYS = {
    "file",
    "filename",
    "content",
    "raw",
    "body",
    "data",
    "password",
    "secret",
    "token",
    "authorization",
}


def _client_ip(request):
    meta = getattr(request, "META", None) or {}
    value = meta.get("REMOTE_ADDR")
    if not value:
        return None
    try:
        ipaddress.ip_address(value)
    except (TypeError, ValueError):
        return None
    return value


def _sanitize_metadata(metadata):
    if not metadata:
        return {}
    clean = {}
    for key, value in metadata.items():
        name = str(key)
        if name.lower() in SENSITIVE_KEYS:
            continue
        if value is None or isinstance(value, (bool, int, float)):
            clean[name] = value
        else:
            clean[name] = str(value)[:500]
    return clean


def log_audit(request, action, target_type="", target_id="", metadata=None):
    user = getattr(request, "user", None)
    if user is None or not getattr(user, "is_authenticated", False):
        user = None
    return AuditLog.objects.create(
        organization=getattr(user, "organization", None),
        user=user,
        action=action,
        target_type=str(target_type or "")[:100],
        target_id=str(target_id or "")[:255],
        metadata=_sanitize_metadata(metadata),
        ip_address=_client_ip(request),
    )
