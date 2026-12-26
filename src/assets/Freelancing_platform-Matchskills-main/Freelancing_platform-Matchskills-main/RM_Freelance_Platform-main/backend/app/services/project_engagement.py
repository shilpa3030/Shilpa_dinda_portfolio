from app.models import Bid, EscrowAccount, Project
from app.services.reviews_helpers import get_accepted_student_id, review_exists


def escrow_payload(escrow):
    if not escrow:
        return None
    return {
        'escrow_id': escrow.id,
        'amount': escrow.amount,
        'status': escrow.status,
        'payment_method': escrow.payment_method,
        'payment_id': escrow.payment_id,
        'razorpay_order_id': escrow.razorpay_order_id,
        'created_at': escrow.created_at.isoformat(),
        'released_at': escrow.released_at.isoformat() if escrow.released_at else None,
    }


def project_engagement(project, user_id, role):
    bid = Bid.query.get(project.accepted_bid_id) if project.accepted_bid_id else None
    escrow = EscrowAccount.query.filter_by(project_id=project.id).first()
    student_id = bid.student_id if bid else None

    client_reviewed = False
    student_reviewed = False
    if student_id:
        client_reviewed = review_exists(project.id, project.client_id)
        student_reviewed = review_exists(project.id, student_id)

    is_client = role == 'client' and project.client_id == user_id
    is_student = role == 'student' and student_id == user_id

    return {
        'project_id': project.id,
        'project_title': project.title,
        'project_status': project.status,
        'accepted_bid_amount': bid.amount if bid else None,
        'accepted_student_id': student_id,
        'escrow': escrow_payload(escrow),
        'client_review_submitted': client_reviewed,
        'student_review_submitted': student_reviewed,
        'can_pay_escrow': is_client and project.status == 'in_progress' and bid and not escrow,
        'can_release_escrow': is_client and project.status == 'completed' and escrow and escrow.status == 'held',
        'can_review_freelancer': is_client and project.status == 'completed' and not client_reviewed and student_id,
        'can_review_client': is_student and project.status == 'completed' and not student_reviewed,
        'can_mark_complete': is_client and project.status == 'in_progress' and escrow and escrow.status == 'held',
    }
