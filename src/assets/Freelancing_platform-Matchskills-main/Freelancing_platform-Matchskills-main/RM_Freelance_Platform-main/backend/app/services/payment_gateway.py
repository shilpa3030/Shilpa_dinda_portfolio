"""Razorpay integration with demo fallback when keys are not configured."""
import hmac
import hashlib
from datetime import datetime

import razorpay
from flask import current_app


def is_razorpay_configured():
    key_id = (current_app.config.get('RAZORPAY_KEY_ID') or '').strip()
    key_secret = (current_app.config.get('RAZORPAY_KEY_SECRET') or '').strip()
    if not key_id or not key_secret:
        return False
    placeholders = ('your_razorpay', 'your_razorpay_key', 'changeme')
    return not any(key_id.lower().startswith(p) for p in placeholders)


def get_razorpay_client():
    return razorpay.Client(
        auth=(
            current_app.config['RAZORPAY_KEY_ID'],
            current_app.config['RAZORPAY_KEY_SECRET'],
        )
    )


def create_order(amount_rupees, receipt, notes=None):
    """Amount in INR (rupees); Razorpay expects paise."""
    client = get_razorpay_client()
    amount_paise = int(round(float(amount_rupees) * 100))
    if amount_paise < 100:
        amount_paise = 100
    payload = {
        'amount': amount_paise,
        'currency': 'INR',
        'receipt': receipt[:40],
        'payment_capture': 1,
    }
    if notes:
        payload['notes'] = notes
    return client.order.create(data=payload)


def verify_payment_signature(order_id, payment_id, signature):
    client = get_razorpay_client()
    body = f'{order_id}|{payment_id}'
    client.utility.verify_payment_signature({
        'razorpay_order_id': order_id,
        'razorpay_payment_id': payment_id,
        'razorpay_signature': signature,
    })
    return True


def verify_signature_manual(order_id, payment_id, signature):
    secret = current_app.config['RAZORPAY_KEY_SECRET'].encode('utf-8')
    body = f'{order_id}|{payment_id}'.encode('utf-8')
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def demo_payment_id(project_id):
    return f'DEMO_{project_id}_{int(datetime.utcnow().timestamp())}'
