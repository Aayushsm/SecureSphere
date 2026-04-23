from datetime import timedelta, datetime
import os
import uuid

from flask import (
    Blueprint,
    render_template,
    redirect,
    url_for,
    flash,
    request,
    session,
    current_app,
    abort,
)
from flask_login import login_user, logout_user, login_required, current_user
from sqlalchemy import or_, and_
from werkzeug.utils import secure_filename

from flask import abort
from app.models import ActivityLog

from app.forms import SQLiSimulationForm, BruteForceSimulationForm
from app.models import AttackSimulationLog

from app.forms import PrivacyRiskForm
from app.models import PrivacyDataRecord, TrackingRiskEvent

from datetime import timedelta, datetime
import random
from app.models import RecoveryOTP
from app.forms import ForgotPasswordForm, ResetPasswordForm

from app import db, bcrypt
from app.forms import (
    RegisterForm,
    LoginForm,
    OTPForm,
    PrivacySettingsForm,
    PostForm,
    MessageForm,
    UploadForm,
)
from app.models import User, ActivityLog, Post, Message, FileUpload
from app.security import (
    generate_otp,
    is_account_locked,
    register_failed_attempt,
    reset_failed_attempts,
    encrypt_message,
    decrypt_message,
)

main = Blueprint("main", __name__)


def log_event(event_type, status="info", user_id=None, details=None):
    log = ActivityLog(
        user_id=user_id,
        event_type=event_type,
        event_status=status,
        ip_address=request.remote_addr,
        user_agent=(request.user_agent.string[:255] if request.user_agent else None),
        details=details,
    )
    db.session.add(log)
    db.session.commit()


def can_view_post(post, viewer):
    if viewer.is_authenticated and post.user_id == viewer.id:
        return True
    if post.visibility == "public":
        return True
    if post.visibility == "friends" and viewer.is_authenticated:
        return True
    return False


def allowed_file(filename):
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in current_app.config["ALLOWED_EXTENSIONS"]


@main.route("/")
def index():
    return render_template("index.html")


@main.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("main.profile"))

    form = RegisterForm()
    if form.validate_on_submit():
        existing_email = User.query.filter_by(email=form.email.data.lower().strip()).first()
        existing_username = User.query.filter_by(username=form.username.data.strip()).first()

        if existing_email:
            flash("Email already registered.", "danger")
            return redirect(url_for("main.register"))

        if existing_username:
            flash("Username already taken.", "danger")
            return redirect(url_for("main.register"))

        hashed_pw = bcrypt.generate_password_hash(form.password.data).decode("utf-8")

        user = User(
            username=form.username.data.strip(),
            email=form.email.data.lower().strip(),
            password_hash=hashed_pw,
            twofa_enabled=form.twofa_enabled.data,
        )
        db.session.add(user)
        db.session.commit()

        log_event("register_success", "info", user_id=user.id, details="New user registered")
        flash("Account created successfully. Please login.", "success")
        return redirect(url_for("main.login"))

    return render_template("auth/register.html", form=form)


@main.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.profile"))

    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data.lower().strip()
        user = User.query.filter_by(email=email).first()

        if not user:
            log_event("login_failed", "warning", details=f"Unknown email: {email}")
            flash("Invalid credentials.", "danger")
            return redirect(url_for("main.login"))

        if is_account_locked(user):
            log_event("account_locked_login_attempt", "critical", user_id=user.id, details="Attempt during lockout")
            flash("Account temporarily locked due to failed attempts. Try again later.", "danger")
            return redirect(url_for("main.login"))

        if not bcrypt.check_password_hash(user.password_hash, form.password.data):
            register_failed_attempt(user)
            db.session.commit()
            log_event(
                "login_failed",
                "warning",
                user_id=user.id,
                details=f"Failed attempts: {user.failed_login_attempts}",
            )
            flash("Invalid credentials.", "danger")
            return redirect(url_for("main.login"))

        reset_failed_attempts(user)
        user.last_login_at = datetime.utcnow()
        db.session.commit()

        if user.twofa_enabled:
            otp = generate_otp()
            session["pending_2fa_user_id"] = user.id
            session["pending_2fa_otp"] = otp
            session.permanent = True
            main.permanent_session_lifetime = timedelta(minutes=5)

            log_event("otp_generated", "info", user_id=user.id, details=f"Simulated OTP: {otp}")
            flash(f"Simulated OTP for demo: {otp}", "warning")
            return redirect(url_for("main.verify_otp"))

        login_user(user)
        log_event("login_success", "info", user_id=user.id, details="Logged in without OTP")
        flash("Login successful!", "success")
        return redirect(url_for("main.feed"))

    return render_template("auth/login.html", form=form)


@main.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    pending_user_id = session.get("pending_2fa_user_id")
    pending_otp = session.get("pending_2fa_otp")

    if not pending_user_id or not pending_otp:
        flash("No OTP session found. Please login again.", "warning")
        return redirect(url_for("main.login"))

    user = User.query.get(pending_user_id)
    if not user:
        session.pop("pending_2fa_user_id", None)
        session.pop("pending_2fa_otp", None)
        flash("User not found. Please login again.", "danger")
        return redirect(url_for("main.login"))

    form = OTPForm()
    if form.validate_on_submit():
        entered = form.otp_code.data.strip()
        if entered == pending_otp:
            login_user(user)
            session.pop("pending_2fa_user_id", None)
            session.pop("pending_2fa_otp", None)
            log_event("otp_verified", "info", user_id=user.id, details="2FA success")
            flash("OTP verified. Login successful!", "success")
            return redirect(url_for("main.feed"))
        else:
            log_event("otp_failed", "warning", user_id=user.id, details="Incorrect OTP")
            flash("Invalid OTP.", "danger")
            return redirect(url_for("main.verify_otp"))

    return render_template("auth/verify_otp.html", form=form)


@main.route("/profile")
@login_required
def profile():
    my_posts_count = Post.query.filter_by(user_id=current_user.id).count()
    return render_template("auth/profile.html", my_posts_count=my_posts_count)


@main.route("/privacy/settings", methods=["GET", "POST"])
@login_required
def privacy_settings():
    form = PrivacySettingsForm()

    if request.method == "GET":
        form.profile_visibility.data = current_user.profile_visibility
        form.default_post_visibility.data = current_user.default_post_visibility

    if form.validate_on_submit():
        current_user.profile_visibility = form.profile_visibility.data
        current_user.default_post_visibility = form.default_post_visibility.data
        db.session.commit()

        log_event(
            "privacy_settings_updated",
            "info",
            user_id=current_user.id,
            details=f"profile={current_user.profile_visibility}, post={current_user.default_post_visibility}",
        )
        flash("Privacy settings updated successfully.", "success")
        return redirect(url_for("main.profile"))

    return render_template("privacy/settings.html", form=form)


@main.route("/posts/create", methods=["GET", "POST"])
@login_required
def create_post():
    form = PostForm()

    if request.method == "GET":
        form.visibility.data = current_user.default_post_visibility

    if form.validate_on_submit():
        post = Post(
            user_id=current_user.id,
            content=form.content.data.strip(),
            visibility=form.visibility.data,
        )
        db.session.add(post)
        db.session.commit()

        log_event("post_created", "info", user_id=current_user.id, details=f"Post #{post.id} visibility={post.visibility}")
        flash("Post created successfully.", "success")
        return redirect(url_for("main.feed"))

    return render_template("posts/create_post.html", form=form)


@main.route("/feed")
def feed():
    all_posts = Post.query.order_by(Post.created_at.desc()).all()
    visible_posts = [p for p in all_posts if can_view_post(p, current_user)]
    return render_template("posts/feed.html", posts=visible_posts)


# -------------------- Phase 6: Encrypted Messaging --------------------

@main.route("/messages")
@login_required
def inbox():
    users = User.query.filter(User.id != current_user.id).order_by(User.username.asc()).all()
    return render_template("messages/inbox.html", users=users)


@main.route("/messages/<int:user_id>", methods=["GET", "POST"])
@login_required
def chat(user_id):
    other_user = User.query.get_or_404(user_id)

    if other_user.id == current_user.id:
        flash("You cannot message yourself.", "warning")
        return redirect(url_for("main.inbox"))

    form = MessageForm()

    if form.validate_on_submit():
        encrypted_text = encrypt_message(form.content.data.strip())
        msg = Message(
            sender_id=current_user.id,
            receiver_id=other_user.id,
            encrypted_content=encrypted_text,
        )
        db.session.add(msg)
        db.session.commit()

        log_event("message_sent", "info", user_id=current_user.id, details=f"to user_id={other_user.id}")
        flash("Secure message sent.", "success")
        return redirect(url_for("main.chat", user_id=other_user.id))

    conversation = Message.query.filter(
        or_(
            and_(Message.sender_id == current_user.id, Message.receiver_id == other_user.id),
            and_(Message.sender_id == other_user.id, Message.receiver_id == current_user.id),
        )
    ).order_by(Message.created_at.asc()).all()

    chat_messages = []
    for m in conversation:
        chat_messages.append(
            {
                "id": m.id,
                "is_mine": (m.sender_id == current_user.id),
                "sender_name": m.sender.username,
                "text": decrypt_message(m.encrypted_content),
                "created_at": m.created_at,
            }
        )

    return render_template(
        "messages/chat.html",
        other_user=other_user,
        form=form,
        chat_messages=chat_messages,
    )


# -------------------- Phase 7: Secure Uploads --------------------

@main.route("/upload", methods=["GET", "POST"])
@login_required
def upload_file():
    form = UploadForm()

    if form.validate_on_submit():
        uploaded_file = form.file.data
        original_filename = uploaded_file.filename or ""

        if not original_filename:
            flash("No file selected.", "danger")
            return redirect(url_for("main.upload_file"))

        if not allowed_file(original_filename):
            log_event(
                "upload_blocked_extension",
                "warning",
                user_id=current_user.id,
                details=f"Blocked file type: {original_filename}",
            )
            flash("File type not allowed.", "danger")
            return redirect(url_for("main.upload_file"))

        safe_name = secure_filename(original_filename)
        ext = safe_name.rsplit(".", 1)[1].lower()
        unique_name = f"{uuid.uuid4().hex}.{ext}"
        save_path = os.path.join(current_app.config["UPLOAD_FOLDER"], unique_name)

        uploaded_file.save(save_path)

        file_size = os.path.getsize(save_path)
        file_record = FileUpload(
            user_id=current_user.id,
            original_filename=original_filename,
            stored_filename=unique_name,
            file_type=ext,
            file_size=file_size,
            is_safe=True,
        )
        db.session.add(file_record)
        db.session.commit()

        log_event(
            "file_uploaded",
            "info",
            user_id=current_user.id,
            details=f"original={original_filename}, stored={unique_name}, size={file_size}",
        )

        flash("File uploaded securely.", "success")
        return redirect(url_for("main.my_uploads"))

    return render_template("uploads/upload.html", form=form)


@main.route("/my-uploads")
@login_required
def my_uploads():
    uploads = FileUpload.query.filter_by(user_id=current_user.id).order_by(FileUpload.uploaded_at.desc()).all()
    return render_template("uploads/my_uploads.html", uploads=uploads)


# -------------------- Phase 8: Activity Monitoring --------------------

@main.route("/security/my-activity")
@login_required
def my_activity():
    logs = (
        ActivityLog.query
        .filter_by(user_id=current_user.id)
        .order_by(ActivityLog.created_at.desc())
        .limit(200)
        .all()
    )
    return render_template("security/my_activity.html", logs=logs)


@main.route("/security/dashboard")
@login_required
def security_dashboard():
    if not current_user.is_admin:
        log_event(
            "unauthorized_security_dashboard_access",
            "warning",
            user_id=current_user.id,
            details="Non-admin tried to access security dashboard",
        )
        abort(403)

    level = request.args.get("level", "").strip().lower()
    event = request.args.get("event", "").strip().lower()

    query = ActivityLog.query

    if level in {"info", "warning", "critical"}:
        query = query.filter(ActivityLog.event_status == level)

    if event:
        query = query.filter(ActivityLog.event_type.ilike(f"%{event}%"))

    logs = query.order_by(ActivityLog.created_at.desc()).limit(500).all()

    total_logs = ActivityLog.query.count()
    critical_count = ActivityLog.query.filter_by(event_status="critical").count()
    warning_count = ActivityLog.query.filter_by(event_status="warning").count()
    failed_logins = ActivityLog.query.filter(ActivityLog.event_type == "login_failed").count()

    return render_template(
        "security/dashboard.html",
        logs=logs,
        total_logs=total_logs,
        critical_count=critical_count,
        warning_count=warning_count,
        failed_logins=failed_logins,
        selected_level=level,
        selected_event=event,
    )

@main.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if current_user.is_authenticated:
        return redirect(url_for("main.profile"))

    form = ForgotPasswordForm()
    if form.validate_on_submit():
        email = form.email.data.lower().strip()
        user = User.query.filter_by(email=email).first()

        # Always show generic message (prevents account enumeration)
        generic_msg = "If this email exists, a reset OTP has been generated (demo mode)."

        if not user:
            log_event("password_reset_requested_unknown_email", "warning", details=f"email={email}")
            flash(generic_msg, "info")
            return redirect(url_for("main.forgot_password"))

        # Invalidate old unused OTPs for this user/purpose
        RecoveryOTP.query.filter_by(user_id=user.id, purpose="password_reset", is_used=False).update({"is_used": True})

        otp = f"{random.randint(100000, 999999)}"
        expires_at = datetime.utcnow() + timedelta(minutes=10)

        otp_row = RecoveryOTP(
            user_id=user.id,
            otp_code=otp,
            purpose="password_reset",
            expires_at=expires_at,
            is_used=False,
        )
        db.session.add(otp_row)
        db.session.commit()

        log_event(
            "password_reset_otp_generated",
            "warning",
            user_id=user.id,
            details=f"Demo OTP generated, expires_at={expires_at.isoformat()}",
        )

        # Demo only: show OTP via flash
        flash(generic_msg, "info")
        flash(f"[Demo] Your password reset OTP is: {otp}", "warning")
        return redirect(url_for("main.reset_password"))

    return render_template("auth/forgot_password.html", form=form)


@main.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    if current_user.is_authenticated:
        return redirect(url_for("main.profile"))

    form = ResetPasswordForm()
    if form.validate_on_submit():
        email = form.email.data.lower().strip()
        otp_code = form.otp_code.data.strip()
        new_password = form.new_password.data

        user = User.query.filter_by(email=email).first()
        if not user:
            log_event("password_reset_failed", "warning", details=f"Unknown email: {email}")
            flash("Invalid reset request.", "danger")
            return redirect(url_for("main.reset_password"))

        otp_row = (
            RecoveryOTP.query
            .filter_by(user_id=user.id, purpose="password_reset", otp_code=otp_code, is_used=False)
            .order_by(RecoveryOTP.created_at.desc())
            .first()
        )

        if not otp_row:
            log_event("password_reset_failed_invalid_otp", "warning", user_id=user.id, details="Invalid OTP")
            flash("Invalid or expired OTP.", "danger")
            return redirect(url_for("main.reset_password"))

        if otp_row.expires_at < datetime.utcnow():
            otp_row.is_used = True
            db.session.commit()
            log_event("password_reset_failed_expired_otp", "warning", user_id=user.id, details="Expired OTP")
            flash("OTP expired. Please request a new one.", "danger")
            return redirect(url_for("main.forgot_password"))

        # Success: update password
        user.password_hash = bcrypt.generate_password_hash(new_password).decode("utf-8")
        user.failed_login_attempts = 0
        user.lockout_until = None
        otp_row.is_used = True
        db.session.commit()

        log_event("password_reset_success", "info", user_id=user.id, details="Password reset completed")
        flash("Password reset successful. Please login.", "success")
        return redirect(url_for("main.login"))

    return render_template("auth/reset_password.html", form=form)

def detect_sqli_payload(payload: str):
    """
    Basic educational SQLi detector (pattern-based).
    This is for simulation/training only.
    """
    p = payload.lower()

    suspicious_patterns = [
        "' or '1'='1",
        "\" or \"1\"=\"1",
        "' or 1=1",
        "\" or 1=1",
        "union select",
        "--",
        "/*",
        "*/",
        "drop table",
        "information_schema",
        "xp_cmdshell",
        "'; ",
        "\"; ",
    ]

    for pattern in suspicious_patterns:
        if pattern in p:
            return True, f"Matched pattern: {pattern}"

    return False, "No known SQLi pattern detected"


@main.route("/security/simulations")
@login_required
def simulation_home():
    return render_template("security/simulations_home.html")


@main.route("/security/simulations/sqli", methods=["GET", "POST"])
@login_required
def sqli_simulation():
    form = SQLiSimulationForm()
    result = None

    if form.validate_on_submit():
        payload = form.payload.data.strip()

        blocked, reason = detect_sqli_payload(payload)

        sim_log = AttackSimulationLog(
            user_id=current_user.id,
            attack_type="sql_injection",
            payload=payload,
            blocked=blocked,
            notes=reason
        )
        db.session.add(sim_log)
        db.session.commit()

        status = "critical" if blocked else "info"
        log_event(
            "sqli_simulation_executed",
            status,
            user_id=current_user.id,
            details=f"blocked={blocked}; reason={reason}"
        )

        result = {
            "blocked": blocked,
            "reason": reason,
            "payload": payload
        }

        if blocked:
            flash("⚠️ Payload flagged as suspicious and blocked (simulation).", "warning")
        else:
            flash("✅ Payload not flagged by current detector rules.", "info")

    return render_template("security/sqli_simulation.html", form=form, result=result)


@main.route("/security/simulations/bruteforce", methods=["GET", "POST"])
@login_required
def brute_force_simulation():
    form = BruteForceSimulationForm()
    result = None

    # Educational lockout model
    LOCK_THRESHOLD = 5

    if form.validate_on_submit():
        attempts = int(form.attempts.data)
        blocked = attempts >= LOCK_THRESHOLD

        if blocked:
            notes = f"Lockout triggered at threshold {LOCK_THRESHOLD}. Simulated attempts={attempts}"
        else:
            notes = f"No lockout. Simulated attempts={attempts}, threshold={LOCK_THRESHOLD}"

        sim_log = AttackSimulationLog(
            user_id=current_user.id,
            attack_type="brute_force",
            payload=f"attempts={attempts}",
            blocked=blocked,
            notes=notes
        )
        db.session.add(sim_log)
        db.session.commit()

        status = "critical" if blocked else "info"
        log_event(
            "bruteforce_simulation_executed",
            status,
            user_id=current_user.id,
            details=notes
        )

        result = {
            "attempts": attempts,
            "threshold": LOCK_THRESHOLD,
            "blocked": blocked,
            "notes": notes
        }

        if blocked:
            flash("⚠️ Brute-force behavior would trigger lockout.", "warning")
        else:
            flash("✅ Attempt volume below lockout threshold.", "info")

    return render_template("security/bruteforce_simulation.html", form=form, result=result)


@main.route("/security/simulations/history")
@login_required
def simulation_history():
    rows = (
        AttackSimulationLog.query
        .filter_by(user_id=current_user.id)
        .order_by(AttackSimulationLog.created_at.desc())
        .limit(200)
        .all()
    )
    return render_template("security/simulation_history.html", rows=rows)

def compute_privacy_risk_score(data):
    score = 0
    reasons = []

    if data.get("shared_email"):
        score += 15
        reasons.append("Public email can increase phishing risk.")
    if data.get("shared_phone"):
        score += 20
        reasons.append("Public phone can increase spam/smishing risk.")
    if data.get("shared_location"):
        score += 25
        reasons.append("Location sharing may expose movement patterns.")
    if data.get("shared_birthday"):
        score += 15
        reasons.append("Birth date can aid identity guessing.")
    if data.get("shared_documents"):
        score += 30
        reasons.append("Sensitive documents carry high identity theft risk.")

    visibility = data.get("profile_visibility")
    if visibility == "public":
        score += 20
        reasons.append("Public profile increases data exposure.")
    elif visibility == "friends":
        score += 10
        reasons.append("Friends-only still carries some exposure risk.")

    if score >= 70:
        level = "high"
    elif score >= 35:
        level = "medium"
    else:
        level = "low"

    return score, level, reasons


@main.route("/privacy/analyzer", methods=["GET", "POST"])
@login_required
def privacy_analyzer():
    form = PrivacyRiskForm()
    result = None

    if request.method == "GET":
        form.profile_visibility.data = current_user.profile_visibility or "friends"

    if form.validate_on_submit():
        payload = {
            "shared_email": bool(form.shared_email.data),
            "shared_phone": bool(form.shared_phone.data),
            "shared_location": bool(form.shared_location.data),
            "shared_birthday": bool(form.shared_birthday.data),
            "shared_documents": bool(form.shared_documents.data),
            "profile_visibility": form.profile_visibility.data,
        }

        score, level, reasons = compute_privacy_risk_score(payload)

        # ✅ Safe logging using ActivityLog only
        log_event(
            "privacy_risk_analyzed",
            "warning" if level in {"medium", "high"} else "info",
            user_id=current_user.id,
            details=(
                f"score={score}, level={level}, "
                f"email={payload['shared_email']}, phone={payload['shared_phone']}, "
                f"location={payload['shared_location']}, birthday={payload['shared_birthday']}, "
                f"documents={payload['shared_documents']}, visibility={payload['profile_visibility']}, "
                f"notes={form.notes.data.strip() if form.notes.data else ''}"
            ),
        )

        result = {"score": score, "level": level, "reasons": reasons}
        flash("Privacy risk analysis completed.", "success")

    return render_template("privacy/analyzer.html", form=form, result=result)


@main.route("/privacy/dashboard")
@login_required
def privacy_dashboard():
    events = (
        ActivityLog.query
        .filter_by(user_id=current_user.id, event_type="privacy_risk_analyzed")
        .order_by(ActivityLog.created_at.desc())
        .limit(100)
        .all()
    )

    high_count = ActivityLog.query.filter_by(
        user_id=current_user.id, event_type="privacy_risk_analyzed", event_status="warning"
    ).count()

    low_count = ActivityLog.query.filter_by(
        user_id=current_user.id, event_type="privacy_risk_analyzed", event_status="info"
    ).count()

    return render_template(
        "privacy/dashboard.html",
        events=events,
        high_count=high_count,
        medium_count=0,  # derived in details for now
        low_count=low_count,
        records=[],      # placeholder since we are not using PrivacyDataRecord table yet
    )


@main.route("/logout")
@login_required
def logout():
    uid = current_user.id
    logout_user()
    log_event("logout", "info", user_id=uid, details="User logged out")
    flash("You have been logged out.", "info")
    return redirect(url_for("main.index"))