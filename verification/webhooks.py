"""
Telling platforms about decisions: signed webhooks through an outbox.

The delivery row is written in the same transaction as the decision, then
sent after commit. So a decision is never announced without being saved,
and never saved without being announced — a failed POST is retried until
the platform accepts it (2xx) or the attempts run out.

Signature (the platform checks it before trusting a message):

    KYC-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>." + raw body)>

Reject messages whose t is more than 5 minutes old (replays), and use the
KYC-Event-Id header to ignore a message already handled (retries).

Payloads carry status only — no names, ID numbers or images. A platform
that needs more asks the API, with its key.
"""

import hashlib
import hmac
import ipaddress
import json
import logging
import secrets
import socket
import time
from datetime import timedelta
from urllib.parse import urlparse

import requests
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from . import crypto
from .models import Platform, Verification, WebhookDelivery

logger = logging.getLogger(__name__)

# Seconds to wait after attempt 1, 2, … ; the last entry repeats. About a day
# and a half in all before giving up.
BACKOFF = (60, 300, 900, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 12 * 3600)
MAX_ATTEMPTS = len(BACKOFF)


def new_secret(platform: Platform) -> str:
    secret = 'whsec_' + secrets.token_urlsafe(32)
    platform.webhook_secret_encrypted = crypto.encrypt(secret)
    platform.save(update_fields=['webhook_secret_encrypted'])
    return secret


def sign(secret: str, timestamp: int, body: bytes) -> str:
    return hmac.new(secret.encode(), f'{timestamp}.'.encode() + body, hashlib.sha256).hexdigest()


def enqueue(v: Verification, event_type: str) -> WebhookDelivery | None:
    """Record a message for the verification's platform; sent after commit."""
    platform = v.subject.platform
    if not platform.webhook_url:
        return None
    d = WebhookDelivery(platform=platform, event_type=event_type, next_attempt_at=timezone.now())
    d.payload = {
        'id': str(d.id),
        'type': event_type,
        'created_at': timezone.now().isoformat(),
        'data': {
            'verification_id': str(v.id),
            'subject_ref': v.subject.external_ref,
            'level': v.level,
            'status': v.status,
            'reason': v.decision_reason,
            'decided_at': v.decided_at.isoformat() if v.decided_at else None,
        },
    }
    d.save()
    transaction.on_commit(lambda: _dispatch(d.id))
    return d


def _dispatch(delivery_id) -> None:
    if settings.CELERY_BROKER_URL:
        from .tasks import deliver_webhook
        deliver_webhook.delay(str(delivery_id))
    else:
        deliver(delivery_id)


def _validate_webhook_target(url: str) -> str | None:
    """Return an error reason if *url* targets a disallowed scheme or non-global IP."""
    parsed = urlparse(url)
    if parsed.scheme not in ('https', 'http'):
        return 'invalid webhook scheme'
    if not settings.DEBUG and parsed.scheme != 'https':
        return 'webhook must use https'
    host = parsed.hostname
    if not host:
        return 'missing webhook host'
    if host.lower() in ('localhost', 'localhost.localdomain'):
        return 'disallowed webhook host'
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == 'https' else 80),
                                       type=socket.SOCK_STREAM)
        except socket.gaierror:
            return None  # Let requests.post surface DNS errors (and keep test mocks working).
        addrs = []
        for info in infos:
            try:
                addrs.append(ipaddress.ip_address(info[4][0].split('%', 1)[0]))
            except ValueError:
                continue
    else:
        addrs = [addr]
    for ip in addrs:
        if not ip.is_global:
            return 'disallowed non-global webhook IP'
    return None


def deliver(delivery_id) -> bool:
    # Claim the row in a short transaction so we never hold a DB connection or
    # row lock across an external HTTP request (up to 10s).
    with transaction.atomic():
        d = (WebhookDelivery.objects.select_for_update(skip_locked=True, of=('self',))
             .select_related('platform').filter(pk=delivery_id).first())
        if d is None:
            return False
        if d.delivered_at or d.next_attempt_at is None:
            return bool(d.delivered_at)
        if not d.platform.webhook_secret_encrypted:
            # Never send a message signed with an empty secret: anyone could forge one.
            d.last_error, d.next_attempt_at = 'platform has no webhook secret', None
            d.save(update_fields=['last_error', 'next_attempt_at'])
            return False
        now = timezone.now()
        # Push next_attempt_at ahead while in flight so retry_due() won't double-pick.
        d.next_attempt_at = now + timedelta(seconds=60)
        d.save(update_fields=['next_attempt_at'])
        webhook_url = d.platform.webhook_url
        platform_slug = d.platform.slug
        secret_encrypted = d.platform.webhook_secret_encrypted
        payload = d.payload

    error = _send_http(delivery_id, webhook_url, secret_encrypted, payload)

    with transaction.atomic():
        d = WebhookDelivery.objects.select_for_update().get(pk=delivery_id)
        if d.delivered_at:
            return True
        now = timezone.now()
        d.attempts += 1
        if not error:
            d.delivered_at, d.next_attempt_at, d.last_error = now, None, ''
        else:
            d.last_error = error[:300]
            d.next_attempt_at = (now + timedelta(seconds=BACKOFF[d.attempts - 1])
                                 if d.attempts < MAX_ATTEMPTS else None)
            logger.warning('Webhook %s to %s failed (attempt %d): %s',
                           d.id, platform_slug, d.attempts, error)
        d.save(update_fields=['attempts', 'delivered_at', 'next_attempt_at', 'last_error'])
    return not error


def _send_http(delivery_id, webhook_url: str, secret_encrypted: str, payload: dict) -> str:
    blocked = _validate_webhook_target(webhook_url)
    if blocked:
        return blocked
    body = json.dumps(payload, separators=(',', ':'), sort_keys=True).encode()
    ts = int(time.time())
    secret = crypto.decrypt(secret_encrypted)
    headers = {
        'Content-Type': 'application/json',
        'User-Agent': 'kyc-service-webhooks/1',
        'KYC-Event-Id': str(delivery_id),
        'KYC-Signature': f't={ts},v1={sign(secret, ts, body)}',
    }
    try:
        r = requests.post(webhook_url, data=body, headers=headers, timeout=10,
                          allow_redirects=False)
        if not 200 <= r.status_code < 300:
            return f'HTTP {r.status_code}'
    except requests.RequestException as exc:
        return type(exc).__name__
    return ''


def retry_due(limit: int = 100) -> int:
    due = (WebhookDelivery.objects
           .filter(delivered_at__isnull=True, next_attempt_at__lte=timezone.now())
           .values_list('id', flat=True)[:limit])
    return sum(1 for pk in due if deliver(pk))
