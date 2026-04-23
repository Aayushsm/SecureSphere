from datetime import datetime, timezone
from flask_login import UserMixin
from app import db


def utc_now():
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)

    # Security/auth fields
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    twofa_enabled = db.Column(db.Boolean, default=False, nullable=False)
    twofa_secret = db.Column(db.String(32), nullable=True)  # optional for future
    failed_login_attempts = db.Column(db.Integer, default=0, nullable=False)
    lockout_until = db.Column(db.DateTime(timezone=True), nullable=True)
    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)

    # Privacy settings
    profile_visibility = db.Column(
        db.String(20), default="public", nullable=False
    )  # public/friends/private
    default_post_visibility = db.Column(
        db.String(20), default="friends", nullable=False
    )  # public/friends/private

    # Audit fields
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = db.Column(
        db.DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )

    # Relationships
    posts = db.relationship("Post", backref="author", lazy=True, cascade="all, delete-orphan")
    sent_messages = db.relationship(
        "Message", foreign_keys="Message.sender_id", backref="sender", lazy=True, cascade="all, delete-orphan"
    )
    received_messages = db.relationship(
        "Message", foreign_keys="Message.receiver_id", backref="receiver", lazy=True, cascade="all, delete-orphan"
    )
    uploads = db.relationship("FileUpload", backref="owner", lazy=True, cascade="all, delete-orphan")
    logs = db.relationship("ActivityLog", backref="user", lazy=True, cascade="all, delete-orphan")
    recovery_otps = db.relationship("RecoveryOTP", backref="user", lazy=True, cascade="all, delete-orphan")
    privacy_records = db.relationship("PrivacyDataRecord", backref="user", lazy=True, cascade="all, delete-orphan")
    risk_events = db.relationship("TrackingRiskEvent", backref="user", lazy=True, cascade="all, delete-orphan")
    attack_simulations = db.relationship("AttackSimulationLog", backref="user", lazy=True, cascade="all, delete-orphan")

    def get_id(self):
        return str(self.id)

    def __repr__(self):
        return f"<User {self.username}>"



class Post(db.Model):
    __tablename__ = "posts"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    content = db.Column(db.Text, nullable=False)
    visibility = db.Column(db.String(20), default="friends", nullable=False)  # public/friends/private
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)

    def __repr__(self):
        return f"<Post {self.id} by user {self.user_id}>"


class Message(db.Model):
    __tablename__ = "messages"

    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    receiver_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)

    # encrypted payload (Phase 6)
    encrypted_content = db.Column(db.Text, nullable=False)

    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)

    def __repr__(self):
        return f"<Message {self.id} {self.sender_id}->{self.receiver_id}>"


class FileUpload(db.Model):
    __tablename__ = "file_uploads"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(255), nullable=False, unique=True)
    file_type = db.Column(db.String(50), nullable=False)
    file_size = db.Column(db.Integer, nullable=False)
    is_safe = db.Column(db.Boolean, default=True, nullable=False)  # simulated scan result
    uploaded_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)

    def __repr__(self):
        return f"<FileUpload {self.original_filename}>"


class ActivityLog(db.Model):
    __tablename__ = "activity_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    event_type = db.Column(db.String(100), nullable=False, index=True)  # login_success/login_failed/etc
    event_status = db.Column(db.String(30), nullable=False, default="info")  # info/warning/critical
    ip_address = db.Column(db.String(64), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    details = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False, index=True)

    def __repr__(self):
        return f"<ActivityLog {self.event_type} {self.event_status}>"


class RecoveryOTP(db.Model):
    __tablename__ = "recovery_otps"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    otp_code = db.Column(db.String(10), nullable=False)  # simulated OTP storage for demo
    purpose = db.Column(db.String(50), nullable=False, default="password_reset")
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    is_used = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)

    def __repr__(self):
        return f"<RecoveryOTP user={self.user_id} used={self.is_used}>"


class PrivacyDataRecord(db.Model):
    """
    Simulates what online platforms/advertisers might collect.
    Used in privacy dashboard module.
    """
    __tablename__ = "privacy_data_records"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    data_type = db.Column(db.String(100), nullable=False)      # e.g., "location", "device_id"
    data_value = db.Column(db.String(255), nullable=False)     # e.g., "city-level"
    source = db.Column(db.String(100), nullable=False)         # e.g., "ad_sdk", "analytics_cookie"
    collected_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)

    def __repr__(self):
        return f"<PrivacyDataRecord {self.data_type}>"


class TrackingRiskEvent(db.Model):
    """
    Simulated risk scoring events for advertising/data-collection awareness.
    """
    __tablename__ = "tracking_risk_events"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    risk_type = db.Column(db.String(100), nullable=False)      # e.g., "cross_site_tracking"
    risk_level = db.Column(db.String(20), nullable=False)      # low/medium/high
    description = db.Column(db.Text, nullable=False)
    detected_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)

    def __repr__(self):
        return f"<TrackingRiskEvent {self.risk_type}:{self.risk_level}>"


class AttackSimulationLog(db.Model):
    """
    Stores ethical hacking simulation attempts/results (SQLi, brute-force).
    """
    __tablename__ = "attack_simulation_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    attack_type = db.Column(db.String(50), nullable=False)  # "sql_injection" / "brute_force"
    payload = db.Column(db.Text, nullable=True)
    blocked = db.Column(db.Boolean, default=True, nullable=False)
    notes = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)

    def __repr__(self):
        return f"<AttackSimulationLog {self.attack_type} blocked={self.blocked}>"