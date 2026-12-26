"""Review validation and rating recalculation."""
from app import db
from app.models import Review, StudentProfile, ClientProfile, Project, Bid


def review_exists(project_id, reviewer_id):
    return Review.query.filter_by(
        project_id=project_id,
        reviewer_id=reviewer_id,
    ).first() is not None


def get_accepted_student_id(project):
    if not project or not project.accepted_bid_id:
        return None
    bid = Bid.query.get(project.accepted_bid_id)
    return bid.student_id if bid else None


def can_review_project(project, reviewer_id, reviewer_role):
    if not project or project.status != 'completed':
        return False, 'Project must be marked completed before leaving a review'
    if review_exists(project.id, reviewer_id):
        return False, 'You have already reviewed for this project'
    student_id = get_accepted_student_id(project)
    if not student_id:
        return False, 'No accepted freelancer on this project'
    if reviewer_role == 'client':
        if project.client_id != reviewer_id:
            return False, 'Unauthorized'
    elif reviewer_role == 'student':
        if student_id != reviewer_id:
            return False, 'Unauthorized'
    else:
        return False, 'Invalid role'
    return True, None


def recalculate_student_rating(user_id):
    profile = StudentProfile.query.filter_by(user_id=user_id).first()
    if not profile:
        return
    reviews = Review.query.filter_by(reviewee_id=user_id).all()
    if reviews:
        profile.avg_rating = sum(r.rating for r in reviews) / len(reviews)
        profile.total_projects = len({r.project_id for r in reviews})
    else:
        profile.avg_rating = 0.0
        profile.total_projects = 0


def recalculate_client_rating(user_id):
    profile = ClientProfile.query.filter_by(user_id=user_id).first()
    if not profile:
        return
    reviews = Review.query.filter_by(reviewee_id=user_id).all()
    profile.avg_rating = (
        sum(r.rating for r in reviews) / len(reviews) if reviews else 0.0
    )


def review_to_dict(review, perspective='received'):
    from app.models import User, Project, StudentProfile, ClientProfile

    project = Project.query.get(review.project_id)
    reviewer = User.query.get(review.reviewer_id)
    reviewee = User.query.get(review.reviewee_id)

    reviewer_label = reviewer.email if reviewer else 'Unknown'
    if reviewer and reviewer.role == 'student':
        sp = StudentProfile.query.filter_by(user_id=reviewer.id).first()
        if sp and sp.name:
            reviewer_label = sp.name
    elif reviewer and reviewer.role == 'client':
        cp = ClientProfile.query.filter_by(user_id=reviewer.id).first()
        if cp and cp.company:
            reviewer_label = cp.company

    reviewee_label = reviewee.email if reviewee else 'Unknown'
    if reviewee and reviewee.role == 'student':
        sp = StudentProfile.query.filter_by(user_id=reviewee.id).first()
        if sp and sp.name:
            reviewee_label = sp.name
    elif reviewee and reviewee.role == 'client':
        cp = ClientProfile.query.filter_by(user_id=reviewee.id).first()
        if cp and cp.company:
            reviewee_label = cp.company

    return {
        'id': review.id,
        'project_id': review.project_id,
        'project_title': project.title if project else 'Project',
        'rating': review.rating,
        'comment': review.comment or '',
        'created_at': review.created_at.isoformat(),
        'reviewer_id': review.reviewer_id,
        'reviewee_id': review.reviewee_id,
        'reviewer_label': reviewer_label,
        'reviewee_label': reviewee_label,
        'reviewer_role': reviewer.role if reviewer else None,
        'perspective': perspective,
    }
