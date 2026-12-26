(function () {
    'use strict';

    var DC = window.DashboardCommon;

    function escapeHtml(s) {
        if (!s) return '';
        var d = document.createElement('div');
        d.textContent = s;
        return d.innerHTML;
    }

    function escrowBadge(status) {
        var map = {
            held: 'bg-warning text-dark',
            released: 'bg-success',
            disputed: 'bg-danger',
            refunded: 'bg-secondary'
        };
        return map[status] || 'bg-secondary';
    }

    window.DashboardPayment = {
        loadConfig: async function () {
            var res = await DC.authFetch('/payment/config');
            if (!res || !res.ok) return { razorpay_enabled: false, demo_mode: true };
            return res.json();
        },

        renderEngagementPanel: function (eng, config, callbacks, opts) {
            if (!eng) return '<p class="text-muted">No project details.</p>';
            opts = opts || {};
            callbacks = callbacks || {};
            var wrapClass = opts.compact ? 'mb-0' : 'mb-4';
            var html = '<div class="card dash-card dash-card--accent engagement-panel ' + wrapClass + '" data-project-id="' + eng.project_id + '">' +
                '<div class="card-body">' +
                '<h3 class="h6 mb-3"><i class="fas fa-wallet me-2 text-fh-primary"></i>Payments &amp; reviews</h3>' +
                '<p class="small text-muted mb-2">Project status: <span class="badge ' + DC.statusBadgeClass(eng.project_status) + '">' +
                escapeHtml(eng.project_status) + '</span></p>';

            if (eng.accepted_bid_amount != null) {
                html += '<p class="small mb-2">Agreed amount: <strong>' + DC.formatCurrency(eng.accepted_bid_amount) + '</strong></p>';
            }

            if (eng.escrow) {
                html += '<p class="small mb-2">Escrow: <span class="badge ' + escrowBadge(eng.escrow.status) + '">' +
                    escapeHtml(eng.escrow.status) + '</span> · ' + DC.formatCurrency(eng.escrow.amount) +
                    ' <span class="text-muted">(' + escapeHtml(eng.escrow.payment_method || 'demo') + ')</span></p>';
            } else if (eng.project_status === 'in_progress') {
                html += '<p class="small text-warning mb-2"><i class="fas fa-info-circle me-1"></i>Escrow not funded yet.</p>';
            }

            html += '<div class="d-flex flex-wrap gap-2 mt-3 engagement-actions">';

            if (eng.can_pay_escrow) {
                html += '<button type="button" class="btn btn-fh btn-sm btn-pay-escrow"><i class="fas fa-credit-card me-1"></i>' +
                    (config && config.razorpay_enabled ? 'Pay with Razorpay' : 'Pay (demo)') + '</button>';
            }
            if (eng.can_mark_complete) {
                html += '<button type="button" class="btn btn-success btn-sm btn-mark-complete"><i class="fas fa-check me-1"></i>Mark complete</button>';
            }
            if (eng.can_release_escrow) {
                html += '<button type="button" class="btn btn-fh btn-sm btn-release-pay"><i class="fas fa-hand-holding-usd me-1"></i>Release payment</button>';
            }
            if (eng.can_review_freelancer) {
                html += '<button type="button" class="btn btn-outline-fh btn-sm btn-review-freelancer"><i class="fas fa-star me-1"></i>Review freelancer</button>';
            }
            if (eng.can_review_client) {
                html += '<button type="button" class="btn btn-outline-fh btn-sm btn-review-client"><i class="fas fa-star me-1"></i>Review client</button>';
            }
            if (eng.client_review_submitted) {
                html += '<span class="badge bg-light text-success align-self-center">You reviewed freelancer</span>';
            }
            if (eng.student_review_submitted) {
                html += '<span class="badge bg-light text-success align-self-center">You reviewed client</span>';
            }

            html += '</div></div></div>';
            return html;
        },

        bindEngagementActions: function (rootEl, eng, config, handlers) {
            if (!rootEl) rootEl = document;
            var payBtn = rootEl.querySelector('.btn-pay-escrow');
            var completeBtn = rootEl.querySelector('.btn-mark-complete');
            var releaseBtn = rootEl.querySelector('.btn-release-pay');
            var revFl = rootEl.querySelector('.btn-review-freelancer');
            var revCl = rootEl.querySelector('.btn-review-client');

            if (payBtn && handlers.onPay) payBtn.addEventListener('click', function () { handlers.onPay(eng, config); });
            if (completeBtn && handlers.onComplete) completeBtn.addEventListener('click', function () { handlers.onComplete(eng); });
            if (releaseBtn && handlers.onRelease) releaseBtn.addEventListener('click', function () { handlers.onRelease(eng); });
            if (revFl && handlers.onReviewFreelancer) revFl.addEventListener('click', function () { handlers.onReviewFreelancer(eng); });
            if (revCl && handlers.onReviewClient) revCl.addEventListener('click', function () { handlers.onReviewClient(eng); });
        },

        payEscrow: async function (eng, config) {
            var amount = eng.accepted_bid_amount;
            if (!amount) {
                DC.toast('No bid amount found.', 'error');
                return;
            }
            if (config.razorpay_enabled && window.Razorpay) {
                var orderRes = await DC.authFetch('/payment/create-order', {
                    method: 'POST',
                    body: JSON.stringify({ project_id: eng.project_id, amount: amount })
                });
                var orderData = await orderRes.json();
                if (!orderRes.ok) {
                    DC.toast(orderData.error || 'Could not create order.', 'error');
                    return;
                }
                var options = {
                    key: config.razorpay_key_id,
                    amount: orderData.amount_paise,
                    currency: orderData.currency || 'INR',
                    name: 'FreelanceHub',
                    description: eng.project_title || 'Project escrow',
                    order_id: orderData.order_id,
                    handler: async function (response) {
                        var verifyRes = await DC.authFetch('/payment/verify', {
                            method: 'POST',
                            body: JSON.stringify({
                                project_id: eng.project_id,
                                amount: amount,
                                razorpay_order_id: response.razorpay_order_id,
                                razorpay_payment_id: response.razorpay_payment_id,
                                razorpay_signature: response.razorpay_signature
                            })
                        });
                        var v = await verifyRes.json();
                        if (verifyRes.ok) {
                            DC.toast('Payment secured in escrow.', 'success');
                            if (window._paymentEngagementReload) window._paymentEngagementReload();
                        } else {
                            DC.toast(v.error || 'Verification failed.', 'error');
                        }
                    },
                    theme: { color: '#1E88E5' }
                };
                new Razorpay(options).open();
                return;
            }
            var demoRes = await DC.authFetch('/payment/demo-pay', {
                method: 'POST',
                body: JSON.stringify({ project_id: eng.project_id, amount: amount })
            });
            var demo = await demoRes.json();
            if (demoRes.ok) {
                DC.toast('Demo payment successful — funds in escrow.', 'success');
                if (window._paymentEngagementReload) window._paymentEngagementReload();
            } else {
                DC.toast(demo.error || 'Payment failed.', 'error');
            }
        },

        openReviewModal: function (opts) {
            var title = opts.title || 'Leave a review';
            var html = '<div class="modal fade" id="reviewModal" tabindex="-1">' +
                '<div class="modal-dialog"><div class="modal-content">' +
                '<div class="modal-header"><h5 class="modal-title">' + escapeHtml(title) + '</h5>' +
                '<button type="button" class="btn-close" data-bs-dismiss="modal"></button></div>' +
                '<div class="modal-body"><form id="reviewModalForm">' +
                '<p class="small text-muted">' + escapeHtml(opts.subtitle || '') + '</p>' +
                '<div class="mb-3"><label class="form-label">Rating (1–5)</label>' +
                '<select class="form-select" id="reviewRating" required>' +
                '<option value="">Choose…</option><option value="5">5 — Excellent</option><option value="4">4 — Good</option>' +
                '<option value="3">3 — Average</option><option value="2">2 — Below average</option><option value="1">1 — Poor</option></select></div>' +
                '<div class="mb-3"><label class="form-label">Comment</label>' +
                '<textarea class="form-control" id="reviewComment" rows="3" placeholder="Share your experience…"></textarea></div>' +
                '<button type="submit" class="btn btn-fh">Submit review</button></form></div></div></div></div>';
            var wrap = document.createElement('div');
            wrap.innerHTML = html;
            document.body.appendChild(wrap);
            var modalEl = document.getElementById('reviewModal');
            var modal = new bootstrap.Modal(modalEl);
            modalEl.addEventListener('hidden.bs.modal', function () { wrap.remove(); }, { once: true });
            modal.show();
            document.getElementById('reviewModalForm').addEventListener('submit', async function (e) {
                e.preventDefault();
                var rating = parseInt(document.getElementById('reviewRating').value, 10);
                var comment = document.getElementById('reviewComment').value;
                var payload = {
                    project_id: opts.projectId,
                    rating: rating,
                    comment: comment
                };
                if (opts.studentId) payload.student_id = opts.studentId;
                var res = await DC.authFetch(opts.submitPath, {
                    method: 'POST',
                    body: JSON.stringify(payload)
                });
                var data = {};
                try { data = await res.json(); } catch (x) { data = {}; }
                if (res.ok) {
                    DC.toast('Review submitted. Thank you!', 'success');
                    modal.hide();
                    if (opts.onSuccess) opts.onSuccess();
                } else {
                    DC.toast(data.error || 'Could not submit review.', 'error');
                }
            });
        },

        renderPaymentsTable: function (items, role) {
            if (!items.length) {
                return '<p class="text-muted mb-0">No payment activity yet. Accept a bid and fund escrow to see entries here.</p>';
            }
            return '<div class="table-responsive"><table class="table table-hover align-middle mb-0">' +
                '<thead class="table-light"><tr><th>Project</th><th>Status</th><th>Amount</th><th>Escrow</th><th></th></tr></thead><tbody>' +
                items.map(function (eng) {
                    var escrow = eng.escrow;
                    var escTxt = escrow ? escrow.status + ' (' + (escrow.payment_method || 'demo') + ')' : '—';
                    var link = role === 'client'
                        ? '/dashboard/client/projects/' + eng.project_id + '/bids'
                        : '/dashboard/freelancer/payments';
                    return '<tr><td><strong>' + escapeHtml(eng.project_title) + '</strong></td>' +
                        '<td><span class="badge ' + DC.statusBadgeClass(eng.project_status) + '">' + escapeHtml(eng.project_status) + '</span></td>' +
                        '<td>' + DC.formatCurrency(eng.accepted_bid_amount) + '</td>' +
                        '<td>' + escapeHtml(escTxt) + '</td>' +
                        '<td><a class="btn btn-sm btn-outline-fh" href="' + link + '">Manage</a></td></tr>';
                }).join('') + '</tbody></table></div>';
        }
    };
})();
