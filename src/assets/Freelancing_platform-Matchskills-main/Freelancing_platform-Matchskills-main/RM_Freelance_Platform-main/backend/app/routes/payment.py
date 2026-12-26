from flask import Blueprint, request, jsonify, current_app
from flask_jwt_extended import jwt_required, get_jwt_identity
from app import db
from app.models import EscrowAccount, Project, Bid, Review
from app.services import payment_gateway as pg
from app.services.reviews_helpers import get_accepted_student_id
from app.services.project_engagement import project_engagement, escrow_payload
from datetime import datetime

bp = Blueprint('payment', __name__, url_prefix='/api/payment')


def _project_access(project, user_id, role):
    if not project:
        return False
    if role == 'client' and project.client_id == user_id:
        return True
    if role == 'student':
        student_id = get_accepted_student_id(project)
        return student_id == user_id
    return False


@bp.route('/config', methods=['GET'])
@jwt_required()
def payment_config():
    razorpay = pg.is_razorpay_configured()
    return jsonify({
        'razorpay_enabled': razorpay,
        'razorpay_key_id': current_app.config.get('RAZORPAY_KEY_ID') if razorpay else None,
        'currency': 'INR',
        'demo_mode': not razorpay,
    }), 200


@bp.route('/project/<int:project_id>/summary', methods=['GET'])
@jwt_required()
def project_payment_summary(project_id):
    try:
        current = get_jwt_identity()
        project = Project.query.get(project_id)
        if not _project_access(project, current['id'], current['role']):
            return jsonify({'error': 'Unauthorized'}), 403
        return jsonify(project_engagement(project, current['id'], current['role'])), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@bp.route('/my', methods=['GET'])
@jwt_required()
def list_my_payments():
    try:
        current = get_jwt_identity()
        items = []

        if current['role'] == 'client':
            projects = Project.query.filter_by(client_id=current['id']).all()
        elif current['role'] == 'student':
            bids = Bid.query.filter_by(student_id=current['id'], status='accepted').all()
            project_ids = [b.project_id for b in bids]
            projects = Project.query.filter(Project.id.in_(project_ids)).all() if project_ids else []
        else:
            return jsonify([]), 200

        for project in projects:
            escrow = EscrowAccount.query.filter_by(project_id=project.id).first()
            if not escrow and project.status not in ('in_progress', 'completed'):
                continue
            eng = project_engagement(project, current['id'], current['role'])
            items.append(eng)

        items.sort(key=lambda x: x['project_id'], reverse=True)
        return jsonify(items), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@bp.route('/create-order', methods=['POST'])
@jwt_required()
def create_order():
    """Client: create Razorpay order or demo escrow placeholder."""
    try:
        current = get_jwt_identity()
        if current['role'] != 'client':
            return jsonify({'error': 'Only clients can fund escrow'}), 403

        data = request.get_json() or {}
        project = Project.query.get(data.get('project_id'))
        if not project or project.client_id != current['id']:
            return jsonify({'error': 'Unauthorized'}), 403
        if project.status != 'in_progress':
            return jsonify({'error': 'Fund escrow after accepting a bid (project in progress)'}), 400

        bid = Bid.query.get(project.accepted_bid_id) if project.accepted_bid_id else None
        if not bid:
            return jsonify({'error': 'No accepted bid'}), 400

        if EscrowAccount.query.filter_by(project_id=project.id).first():
            return jsonify({'error': 'Escrow already exists for this project'}), 400

        amount = float(data.get('amount') or bid.amount)
        if amount <= 0:
            return jsonify({'error': 'Invalid amount'}), 400

        if pg.is_razorpay_configured():
            receipt = f'proj_{project.id}'
            order = pg.create_order(amount, receipt, notes={'project_id': str(project.id)})
            return jsonify({
                'mode': 'razorpay',
                'order_id': order['id'],
                'amount': amount,
                'amount_paise': order['amount'],
                'currency': order['currency'],
                'project_id': project.id,
            }), 200

        return jsonify({
            'mode': 'demo',
            'project_id': project.id,
            'amount': amount,
            'message': 'Use POST /api/payment/demo-pay to simulate card payment',
        }), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@bp.route('/demo-pay', methods=['POST'])
@jwt_required()
def demo_pay():
    """Simulate successful payment when Razorpay keys are not configured."""
    try:
        current = get_jwt_identity()
        if current['role'] != 'client':
            return jsonify({'error': 'Only clients can pay'}), 403
        if pg.is_razorpay_configured():
            return jsonify({'error': 'Use Razorpay checkout when gateway is configured'}), 400

        data = request.get_json() or {}
        project = Project.query.get(data.get('project_id'))
        if not project or project.client_id != current['id']:
            return jsonify({'error': 'Unauthorized'}), 403
        if project.status != 'in_progress':
            return jsonify({'error': 'Project must be in progress'}), 400

        bid = Bid.query.get(project.accepted_bid_id)
        if not bid:
            return jsonify({'error': 'No accepted bid'}), 400
        if EscrowAccount.query.filter_by(project_id=project.id).first():
            return jsonify({'error': 'Already paid'}), 400

        amount = float(data.get('amount') or bid.amount)
        escrow = EscrowAccount(
            project_id=project.id,
            amount=amount,
            payment_method='demo',
            payment_id=pg.demo_payment_id(project.id),
            status='held',
        )
        db.session.add(escrow)
        db.session.commit()
        return jsonify({
            'message': 'Demo payment successful — funds held in escrow',
            'escrow': escrow_payload(escrow),
        }), 201
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500


@bp.route('/verify', methods=['POST'])
@jwt_required()
def verify_razorpay_payment():
    try:
        current = get_jwt_identity()
        if current['role'] != 'client':
            return jsonify({'error': 'Only clients can verify payments'}), 403
        if not pg.is_razorpay_configured():
            return jsonify({'error': 'Razorpay not configured'}), 400

        data = request.get_json() or {}
        project_id = data.get('project_id')
        order_id = data.get('razorpay_order_id')
        payment_id = data.get('razorpay_payment_id')
        signature = data.get('razorpay_signature')

        if not all([project_id, order_id, payment_id, signature]):
            return jsonify({'error': 'Missing payment verification fields'}), 400

        project = Project.query.get(project_id)
        if not project or project.client_id != current['id']:
            return jsonify({'error': 'Unauthorized'}), 403
        if EscrowAccount.query.filter_by(project_id=project.id).first():
            return jsonify({'error': 'Escrow already exists'}), 400

        try:
            pg.verify_payment_signature(order_id, payment_id, signature)
        except Exception:
            if not pg.verify_signature_manual(order_id, payment_id, signature):
                return jsonify({'error': 'Invalid payment signature'}), 400

        bid = Bid.query.get(project.accepted_bid_id)
        amount = float(data.get('amount') or (bid.amount if bid else 0))

        escrow = EscrowAccount(
            project_id=project.id,
            amount=amount,
            payment_method='razorpay',
            payment_id=payment_id,
            razorpay_order_id=order_id,
            status='held',
        )
        db.session.add(escrow)
        db.session.commit()
        return jsonify({
            'message': 'Payment verified — funds held in escrow',
            'escrow': escrow_payload(escrow),
        }), 201
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500


@bp.route('/create-escrow', methods=['POST'])
@jwt_required()
def create_escrow():
    """Legacy/manual escrow (same as demo-pay)."""
    return demo_pay()


@bp.route('/release-escrow/<int:project_id>', methods=['POST'])
@jwt_required()
def release_escrow(project_id):
    try:
        current = get_jwt_identity()
        project = Project.query.get(project_id)
        if not project or project.client_id != current['id']:
            return jsonify({'error': 'Unauthorized'}), 403
        if project.status != 'completed':
            return jsonify({'error': 'Mark the project completed before releasing payment'}), 400

        escrow = EscrowAccount.query.filter_by(project_id=project_id).first()
        if not escrow or escrow.status != 'held':
            return jsonify({'error': 'No held escrow to release'}), 400

        escrow.status = 'released'
        escrow.released_at = datetime.utcnow()
        db.session.commit()
        return jsonify({'message': 'Payment released to freelancer', 'escrow': escrow_payload(escrow)}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500


@bp.route('/escrow/<int:project_id>', methods=['GET'])
@jwt_required()
def get_escrow_status(project_id):
    try:
        current = get_jwt_identity()
        project = Project.query.get(project_id)
        if not _project_access(project, current['id'], current['role']):
            return jsonify({'error': 'Unauthorized'}), 403
        escrow = EscrowAccount.query.filter_by(project_id=project_id).first()
        if not escrow:
            return jsonify({'error': 'Escrow not found'}), 404
        return jsonify(escrow_payload(escrow)), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@bp.route('/dispute/<int:project_id>', methods=['POST'])
@jwt_required()
def raise_dispute(project_id):
    try:
        current = get_jwt_identity()
        project = Project.query.get(project_id)
        if not project:
            return jsonify({'error': 'Project not found'}), 404
        if not _project_access(project, current['id'], current['role']):
            return jsonify({'error': 'Unauthorized'}), 403

        escrow = EscrowAccount.query.filter_by(project_id=project_id).first()
        if not escrow or escrow.status != 'held':
            return jsonify({'error': 'Cannot raise dispute'}), 400

        escrow.status = 'disputed'
        db.session.commit()
        return jsonify({'message': 'Dispute raised — admin will review'}), 200
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': str(e)}), 500
