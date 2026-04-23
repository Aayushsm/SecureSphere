from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField, BooleanField, SelectField, TextAreaField
from wtforms.validators import DataRequired, Email, EqualTo, Length
from flask_wtf.file import FileField, FileRequired
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField, BooleanField, SelectField, TextAreaField, IntegerField
from wtforms.validators import DataRequired, Email, EqualTo, Length, NumberRange
from flask_wtf.file import FileField, FileRequired
from wtforms import StringField, PasswordField, SubmitField, BooleanField, SelectField, TextAreaField, IntegerField
from wtforms.validators import DataRequired, Email, EqualTo, Length, NumberRange, Optional

class RegisterForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired(), Length(min=3, max=30)])
    email = StringField("Email", validators=[DataRequired(), Email(), Length(max=120)])
    password = PasswordField("Password", validators=[DataRequired(), Length(min=8, max=128)])
    confirm_password = PasswordField("Confirm Password", validators=[DataRequired(), EqualTo("password")])
    twofa_enabled = BooleanField("Enable OTP login verification (simulated 2FA)")
    submit = SubmitField("Create Account")


class LoginForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired(), Email(), Length(max=120)])
    password = PasswordField("Password", validators=[DataRequired(), Length(min=8, max=128)])
    submit = SubmitField("Login")


class OTPForm(FlaskForm):
    otp_code = StringField("OTP Code", validators=[DataRequired(), Length(min=6, max=6)])
    submit = SubmitField("Verify OTP")


class PrivacySettingsForm(FlaskForm):
    profile_visibility = SelectField(
        "Profile Visibility",
        choices=[("public", "Public"), ("friends", "Friends Only"), ("private", "Private")],
        validators=[DataRequired()],
    )
    default_post_visibility = SelectField(
        "Default Post Visibility",
        choices=[("public", "Public"), ("friends", "Friends Only"), ("private", "Private")],
        validators=[DataRequired()],
    )
    submit = SubmitField("Save Privacy Settings")


class PostForm(FlaskForm):
    content = TextAreaField("What's on your mind?", validators=[DataRequired(), Length(min=1, max=500)])
    visibility = SelectField(
        "Post Visibility",
        choices=[("public", "Public"), ("friends", "Friends Only"), ("private", "Private (Only Me)")],
        validators=[DataRequired()],
    )
    submit = SubmitField("Post")


class MessageForm(FlaskForm):
    content = TextAreaField("Message", validators=[DataRequired(), Length(min=1, max=1000)])
    submit = SubmitField("Send")


class UploadForm(FlaskForm):
    file = FileField("Choose file", validators=[FileRequired()])
    submit = SubmitField("Upload Securely")


# -------- Phase 9 --------
class ForgotPasswordForm(FlaskForm):
    email = StringField("Registered Email", validators=[DataRequired(), Email(), Length(max=120)])
    submit = SubmitField("Send Reset OTP")


class ResetPasswordForm(FlaskForm):
    email = StringField("Registered Email", validators=[DataRequired(), Email(), Length(max=120)])
    otp_code = StringField("OTP Code", validators=[DataRequired(), Length(min=6, max=6)])
    new_password = PasswordField("New Password", validators=[DataRequired(), Length(min=8, max=128)])
    confirm_new_password = PasswordField(
        "Confirm New Password",
        validators=[DataRequired(), EqualTo("new_password", message="Passwords must match")],
    )
    submit = SubmitField("Reset Password")

# Phase 10

class SQLiSimulationForm(FlaskForm):
    payload = TextAreaField(
        "Test Payload",
        validators=[DataRequired(), Length(min=1, max=500)],
        description="Example: ' OR '1'='1 --"
    )
    submit = SubmitField("Run SQLi Simulation")


class BruteForceSimulationForm(FlaskForm):
    attempts = IntegerField(
        "Number of Login Attempts to Simulate",
        validators=[DataRequired(), NumberRange(min=1, max=50)]
    )
    submit = SubmitField("Run Brute-Force Simulation")

# Phase 11
class PrivacyRiskForm(FlaskForm):
    shared_email = BooleanField("I share my email publicly")
    shared_phone = BooleanField("I share my phone number publicly")
    shared_location = BooleanField("I share my live/location posts")
    shared_birthday = BooleanField("I share my full date of birth")
    shared_documents = BooleanField("I upload personal documents (ID, passport, etc.)")

    profile_visibility = SelectField(
        "Current Profile Visibility",
        choices=[("public", "Public"), ("friends", "Friends Only"), ("private", "Private")],
        validators=[DataRequired()],
    )

    notes = TextAreaField("Notes (optional)", validators=[Optional(), Length(max=500)])
    submit = SubmitField("Analyze Privacy Risk")