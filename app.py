
from flask import (
    Flask, render_template, request, redirect,
    url_for, send_from_directory, abort, session, flash
)
from werkzeug.utils import secure_filename
from werkzeug.security import (
    check_password_hash, generate_password_hash
)
from urllib.parse import urlparse
from datetime import datetime
from functools import wraps
from contextlib import contextmanager
import os
import sqlite3
import uuid
import re
import json


# =========================================================
# 1. APPLICATION CONFIGURATION
# =========================================================

app = Flask(__name__)

app.secret_key = os.environ.get("FAKEGUARD_SECRET_KEY")

if not app.secret_key:
    raise RuntimeError(
        "FAKEGUARD_SECRET_KEY environment variable is missing."
    )

ADMIN_USERNAME = os.environ.get(
    "FAKEGUARD_ADMIN_USERNAME", "admin"
)

ADMIN_PASSWORD_HASH = os.environ.get(
    "FAKEGUARD_ADMIN_PASSWORD_HASH"
)

if not ADMIN_PASSWORD_HASH:
    raise RuntimeError(
        "FAKEGUARD_ADMIN_PASSWORD_HASH environment variable is missing."
    )

BASE_DIR = app.root_path
UPLOAD_FOLDER = os.path.join(BASE_DIR, "evidence_uploads")
DATABASE = os.path.join(BASE_DIR, "fakeguard.db")
MODEL_FILE = os.path.join(BASE_DIR, "fakeguard_tree.json")

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("FAKEGUARD_HTTPS") == "1"
)

ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png"}
MAX_COUNT = 1_000_000_000

FEATURE_NAMES = [
    "username_length",
    "bio_length",
    "full_name_len",
    "has_anonymous_profile_picture",
    "following_count",
    "follower_count",
    "is_private",
    "media_count",
    "following_tag_count",
    "ext_url_present"
]

FEATURE_LABELS = {
    "username_length": "Username Length",
    "bio_length": "Biography Length",
    "full_name_len": "Full Name Length",
    "has_anonymous_profile_picture": "Anonymous Profile Picture",
    "following_count": "Following Count",
    "follower_count": "Follower Count",
    "is_private": "Private Account",
    "media_count": "Post Count",
    "following_tag_count": "Following Tag Count",
    "ext_url_present": "External Link Present"
}


# =========================================================
# 2. DATABASE CONNECTION AND INITIALIZATION
# =========================================================

@contextmanager
def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row

    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def init_db():

    with get_db() as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                profile_url TEXT NOT NULL,
                posts INTEGER NOT NULL,
                followers INTEGER NOT NULL,
                following INTEGER NOT NULL,
                indicators TEXT,
                assessment TEXT,
                score INTEGER,
                created_at TEXT
            )
        """)

        existing_columns = {
            row["name"]
            for row in db.execute(
                "PRAGMA table_info(analyses)"
            ).fetchall()
        }

        new_columns = {
            "features_json": "TEXT",
            "decision_path_json": "TEXT",
            "prediction": "INTEGER",
            "user_id": "INTEGER"
        }

        for column, data_type in new_columns.items():
            if column not in existing_columns:
                db.execute(
                    f"ALTER TABLE analyses ADD COLUMN "
                    f"{column} {data_type}"
                )

        db.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                analysis_id INTEGER,
                filename TEXT NOT NULL,
                original_name TEXT,
                uploaded_at TEXT NOT NULL,
                FOREIGN KEY (analysis_id)
                REFERENCES analyses(id)
            )
        """)

        evidence_columns = {
            row["name"]
            for row in db.execute(
                "PRAGMA table_info(evidence)"
            ).fetchall()
        }

        if "user_id" not in evidence_columns:
            db.execute(
                "ALTER TABLE evidence ADD COLUMN user_id INTEGER"
            )

        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)


init_db()


# =========================================================
# 3. LOGIN PROTECTION
# =========================================================

def login_required(function):
    """Admin-only access."""

    @wraps(function)
    def wrapper(*args, **kwargs):

        if not session.get("admin_logged_in"):
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


def user_required(function):
    """User-only access."""

    @wraps(function)
    def wrapper(*args, **kwargs):

        if not session.get("user_logged_in"):
            return redirect(url_for("user_login"))

        return function(*args, **kwargs)

    return wrapper


def any_login_required(function):
    """Allow either an authenticated admin or user."""

    @wraps(function)
    def wrapper(*args, **kwargs):

        if (
            not session.get("admin_logged_in")
            and not session.get("user_logged_in")
        ):
            return redirect(url_for("user_login"))

        return function(*args, **kwargs)

    return wrapper


def current_user_id():
    if session.get("user_logged_in"):
        return session.get("user_id")
    return None


def can_access_analysis(record):
    """Admins can access all records; users only their own."""

    if not record:
        return False

    if session.get("admin_logged_in"):
        return True

    if session.get("user_logged_in"):
        return record["user_id"] == session.get("user_id")

    return False


# =========================================================
# 4. ADMIN LOGIN AND LOGOUT
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if session.get("admin_logged_in"):
        return redirect(url_for("index"))

    error = None

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if (
            username == ADMIN_USERNAME
            and check_password_hash(
                ADMIN_PASSWORD_HASH, password
            )
        ):

            session.clear()
            session["admin_logged_in"] = True
            session["role"] = "admin"

            return redirect(url_for("index"))

        error = "Invalid admin username or password."

    return render_template("login.html", error=error)


# =========================================================
# 5. USER REGISTRATION
# =========================================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if session.get("user_logged_in"):
        return redirect(url_for("user_dashboard"))

    error = None

    if request.method == "POST":

        full_name = request.form.get(
            "full_name", ""
        ).strip()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get("password", "")
        confirm_password = request.form.get(
            "confirm_password", ""
        )

        if not full_name or not email or not username:
            error = "Please fill in all required fields."

        elif len(full_name) > 100:
            error = "Full name is too long."

        elif not re.fullmatch(
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
            email
        ):
            error = "Enter a valid email address."

        elif not re.fullmatch(
            r"[A-Za-z0-9_.-]{3,30}", username
        ):
            error = (
                "Username must be 3-30 characters. "
                "Use letters, numbers, dots or underscores."
            )

        elif len(password) < 8 or len(password) > 128:
            error = "Password must contain 8-128 characters."

        elif password != confirm_password:
            error = "Passwords do not match."

        else:

            try:

                with get_db() as db:

                    db.execute("""
                        INSERT INTO users (
                            full_name,
                            email,
                            username,
                            password_hash,
                            created_at
                        )
                        VALUES (?, ?, ?, ?, ?)
                    """, (
                        full_name,
                        email,
                        username,
                        generate_password_hash(password),
                        datetime.now().strftime(
                            "%Y-%m-%d %H:%M:%S"
                        )
                    ))

                flash(
                    "Account created successfully. Please log in.",
                    "success"
                )

                return redirect(url_for("user_login"))

            except sqlite3.IntegrityError:
                error = (
                    "Email or username already exists. "
                    "Please use another one."
                )

    return render_template("register.html", error=error)


# =========================================================
# 6. USER LOGIN AND LOGOUT
# =========================================================

@app.route("/user-login", methods=["GET", "POST"])
def user_login():

    if session.get("user_logged_in"):
        return redirect(url_for("user_dashboard"))

    error = None

    if request.method == "POST":

        identity = request.form.get(
            "identity", ""
        ).strip()

        password = request.form.get("password", "")

        with get_db() as db:

            user = db.execute("""
                SELECT * FROM users
                WHERE username = ? COLLATE NOCASE
                   OR email = ? COLLATE NOCASE
            """, (identity, identity)).fetchone()

        if user and check_password_hash(
            user["password_hash"], password
        ):

            session.clear()
            session["user_logged_in"] = True
            session["user_id"] = user["id"]
            session["user_name"] = user["full_name"]
            session["role"] = "user"

            return redirect(url_for("user_dashboard"))

        error = "Invalid username/email or password."

    return render_template("user_login.html", error=error)


@app.route("/logout")
def logout():

    was_user = session.get("user_logged_in", False)

    session.clear()

    if was_user:
        return redirect(url_for("user_login"))

    return redirect(url_for("login"))


# =========================================================
# 7. USER DASHBOARD
# =========================================================

@app.route("/user-dashboard")
@user_required
def user_dashboard():

    with get_db() as db:

        total = db.execute("""
            SELECT COUNT(*) FROM analyses
            WHERE user_id = ?
        """, (session["user_id"],)).fetchone()[0]

        more_patterns = db.execute("""
            SELECT COUNT(*) FROM analyses
            WHERE user_id = ? AND prediction = 1
        """, (session["user_id"],)).fetchone()[0]

        fewer_patterns = db.execute("""
            SELECT COUNT(*) FROM analyses
            WHERE user_id = ? AND prediction = 0
        """, (session["user_id"],)).fetchone()[0]

        recent = db.execute("""
            SELECT * FROM analyses
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 5
        """, (session["user_id"],)).fetchall()

    return render_template(
        "user_dashboard.html",
        user_name=session.get("user_name", "User"),
        total=total,
        more_patterns=more_patterns,
        fewer_patterns=fewer_patterns,
        recent=recent
    )


# =========================================================
# 8. DECISION TREE MODEL
# =========================================================

def load_tree():

    if not os.path.exists(MODEL_FILE):
        raise RuntimeError(
            "fakeguard_tree.json was not found."
        )

    with open(MODEL_FILE, "r", encoding="utf-8") as file:
        tree = json.load(file)

    required_keys = [
        "children_left",
        "children_right",
        "feature",
        "threshold",
        "value"
    ]

    for key in required_keys:
        if key not in tree:
            raise RuntimeError(
                f"Model file is missing: {key}"
            )

    lengths = [
        len(tree[key]) for key in required_keys
    ]

    if len(set(lengths)) != 1 or lengths[0] == 0:
        raise RuntimeError(
            "Decision Tree model arrays are invalid."
        )

    return tree


TREE = load_tree()


def predict_with_tree(features):

    node = 0
    path = []
    visited = set()

    while True:

        if node < 0 or node >= len(TREE["feature"]):
            raise ValueError("Invalid Decision Tree node.")

        if node in visited:
            raise ValueError("Invalid Decision Tree cycle.")

        visited.add(node)

        feature_index = int(TREE["feature"][node])

        if feature_index < 0:

            leaf_values = TREE["value"][node]

            if (
                isinstance(leaf_values, list)
                and len(leaf_values) == 1
                and isinstance(leaf_values[0], list)
            ):
                leaf_values = leaf_values[0]

            if len(leaf_values) < 2:
                raise ValueError(
                    "Decision Tree leaf has invalid class values."
                )

            class_values = [
                float(leaf_values[0]),
                float(leaf_values[1])
            ]

            prediction = (
                1 if class_values[1] > class_values[0] else 0
            )

            total = sum(class_values)

            fake_score = (
                round(class_values[1] / total * 100)
                if total > 0 else 0
            )

            return {
                "prediction": prediction,
                "fake_score": fake_score,
                "leaf_values": class_values,
                "path": path
            }

        if feature_index >= len(FEATURE_NAMES):
            raise ValueError(
                "Model contains an invalid feature index."
            )

        feature_name = FEATURE_NAMES[feature_index]
        feature_value = float(features[feature_name])
        threshold = float(TREE["threshold"][node])

        go_left = feature_value <= threshold

        path.append({
            "node": node,
            "feature": feature_name,
            "label": FEATURE_LABELS[feature_name],
            "input_value": feature_value,
            "threshold": threshold,
            "operator": "<=" if go_left else ">",
            "branch": "Left" if go_left else "Right"
        })

        if go_left:
            node = int(TREE["children_left"][node])
        else:
            node = int(TREE["children_right"][node])


# =========================================================
# 9. PROFILE URL VALIDATION
# =========================================================

def validate_instagram_profile(value):

    value = value.strip()

    if not value:
        raise ValueError(
            "Enter an Instagram username or URL."
        )

    if "://" not in value:

        username = value.lstrip("@")

        if not re.fullmatch(
            r"[A-Za-z0-9._]{1,30}", username
        ):
            raise ValueError("Invalid Instagram username.")

        return (
            username,
            f"https://www.instagram.com/{username}/"
        )

    parsed = urlparse(value)

    if (
        parsed.scheme not in ("http", "https")
        or parsed.hostname not in (
            "instagram.com", "www.instagram.com"
        )
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 80, 443)
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "Enter a valid Instagram profile URL."
        )

    parts = parsed.path.strip("/").split("/")

    if len(parts) != 1:
        raise ValueError(
            "Enter one Instagram profile URL."
        )

    username = parts[0]

    if not re.fullmatch(
        r"[A-Za-z0-9._]{1,30}", username
    ):
        raise ValueError("Invalid Instagram username.")

    return (
        username,
        f"https://www.instagram.com/{username}/"
    )


# =========================================================
# 10. FORM VALIDATION
# =========================================================

def get_integer(form, field, label):

    raw = form.get(field, "").strip()

    if not raw:
        raise ValueError(f"{label} is required.")

    try:
        value = int(raw)
    except ValueError:
        raise ValueError(
            f"{label} must be a whole number."
        )

    if value < 0 or value > MAX_COUNT:
        raise ValueError(
            f"{label} must be between 0 and {MAX_COUNT}."
        )

    return value


def get_boolean(form, field, label):

    value = form.get(field, "0")

    if value not in ("0", "1"):
        raise ValueError(f"Invalid value for {label}.")

    return int(value)


# =========================================================
# 11. ADMIN DASHBOARD
# =========================================================

@app.route("/")
@login_required
def index():

    with get_db() as db:

        total_analyses = db.execute(
            "SELECT COUNT(*) FROM analyses"
        ).fetchone()[0]

        total_evidence = db.execute(
            "SELECT COUNT(*) FROM evidence"
        ).fetchone()[0]

        total_flagged = db.execute(
            "SELECT COUNT(*) FROM analyses "
            "WHERE prediction = 1"
        ).fetchone()[0]

        recent = db.execute("""
            SELECT * FROM analyses
            ORDER BY id DESC
            LIMIT 5
        """).fetchall()

    stats = {
        "total_analyses": total_analyses,
        "total_evidence": total_evidence,
        "total_flagged": total_flagged,
        "total_reviewed": total_analyses - total_flagged
    }

    return render_template(
        "index.html",
        stats=stats,
        recent=recent
    )


# =========================================================
# 12. PROFILE ANALYSIS
# =========================================================

@app.route("/analyze", methods=["POST"])
@any_login_required
def analyze():

    try:

        username, profile_url = validate_instagram_profile(
            request.form.get("profile_url", "")
        )

        posts = get_integer(
            request.form, "posts_count", "Posts count"
        )

        followers = get_integer(
            request.form, "followers_count", "Followers count"
        )

        following = get_integer(
            request.form, "following_count", "Following count"
        )

        following_tag_count = get_integer(
            request.form,
            "following_tag_count",
            "Following tag count"
        )

        bio = request.form.get("bio", "").strip()
        full_name = request.form.get("full_name", "").strip()

        if len(bio) > 5000:
            raise ValueError("Biography is too long.")

        if len(full_name) > 200:
            raise ValueError("Full name is too long.")

        anonymous_picture = get_boolean(
            request.form,
            "has_anonymous_profile_picture",
            "Profile picture"
        )

        is_private = get_boolean(
            request.form, "is_private", "Private account"
        )

        ext_url_present = get_boolean(
            request.form, "ext_url_present", "External URL"
        )

        features = {
            "username_length": len(username),
            "bio_length": len(bio),
            "full_name_len": len(full_name),
            "has_anonymous_profile_picture": anonymous_picture,
            "following_count": following,
            "follower_count": followers,
            "is_private": is_private,
            "media_count": posts,
            "following_tag_count": following_tag_count,
            "ext_url_present": ext_url_present
        }

        result = predict_with_tree(features)

        prediction = result["prediction"]
        score = result["fake_score"]
        decision_path = result["path"]

        if prediction == 1:
            assessment = (
                "Model Indicates More Fake-Profile Patterns"
            )
        else:
            assessment = (
                "Model Indicates Fewer Fake-Profile Patterns"
            )

        indicators = []

        if anonymous_picture:
            indicators.append(
                "Profile picture was reported as anonymous or unavailable."
            )

        if following > 1000 and followers < 100:
            indicators.append(
                "Large difference between following and follower counts."
            )

        if not bio:
            indicators.append(
                "No biography information was supplied."
            )

        if not ext_url_present:
            indicators.append(
                "No external profile link was reported."
            )

        if not indicators:
            indicators.append(
                "No listed manual indicators were identified."
            )

        features_json = json.dumps(features)
        path_json = json.dumps(decision_path)

        created_at = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        owner_id = current_user_id()

        with get_db() as db:

            cursor = db.execute("""
                INSERT INTO analyses (
                    username, profile_url, posts,
                    followers, following, indicators,
                    assessment, score, created_at,
                    features_json, decision_path_json,
                    prediction, user_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                username,
                profile_url,
                posts,
                followers,
                following,
                "||".join(indicators),
                assessment,
                score,
                created_at,
                features_json,
                path_json,
                prediction,
                owner_id
            ))

            result_id = cursor.lastrowid

        maximum = max(posts, followers, following, 1)

        return render_template(
            "result.html",
            result_id=result_id,
            username=username,
            profile_url=profile_url,
            posts=posts,
            followers=followers,
            following=following,
            indicators=indicators,
            assessment=assessment,
            score=score,
            prediction=prediction,
            decision_path=decision_path,
            features=features,
            posts_width=posts / maximum * 100,
            followers_width=followers / maximum * 100,
            following_width=following / maximum * 100
        )

    except ValueError as error:

        flash(str(error), "error")

        if session.get("user_logged_in"):
            return redirect(url_for("user_dashboard"))

        return redirect(url_for("index"))

    except Exception:

        app.logger.exception("Profile analysis failed.")

        flash(
            "Analysis could not be completed. Check the model and input data.",
            "error"
        )

        if session.get("user_logged_in"):
            return redirect(url_for("user_dashboard"))

        return redirect(url_for("index"))


# =========================================================
# 13. ANALYSIS HISTORY
# =========================================================

@app.route("/analysis-history")
@any_login_required
def analysis_history():

    with get_db() as db:

        if session.get("admin_logged_in"):

            records = db.execute("""
                SELECT * FROM analyses
                ORDER BY id DESC
            """).fetchall()

        else:

            records = db.execute("""
                SELECT * FROM analyses
                WHERE user_id = ?
                ORDER BY id DESC
            """, (session["user_id"],)).fetchall()

    return render_template(
        "analysis_history.html",
        records=records
    )


# =========================================================
# 14. DETAILED REPORT
# =========================================================

@app.route("/report/<int:report_id>")
@any_login_required
def report(report_id):

    with get_db() as db:

        record = db.execute(
            "SELECT * FROM analyses WHERE id = ?",
            (report_id,)
        ).fetchone()

        if not can_access_analysis(record):
            abort(404)

        if session.get("admin_logged_in"):

            evidence = db.execute("""
                SELECT * FROM evidence
                WHERE analysis_id = ?
                ORDER BY id DESC
            """, (report_id,)).fetchall()

        else:

            evidence = db.execute("""
                SELECT * FROM evidence
                WHERE analysis_id = ? AND user_id = ?
                ORDER BY id DESC
            """, (
                report_id,
                session["user_id"]
            )).fetchall()

    indicators = (
        record["indicators"].split("||")
        if record["indicators"] else []
    )

    decision_path = (
        json.loads(record["decision_path_json"])
        if record["decision_path_json"] else []
    )

    features = (
        json.loads(record["features_json"])
        if record["features_json"] else {}
    )

    return render_template(
        "report.html",
        result=record,
        indicators=indicators,
        decision_path=decision_path,
        features=features,
        evidence=evidence
    )


# =========================================================
# 15. PROFILE COMPARISON
# =========================================================

@app.route("/compare", methods=["GET", "POST"])
@any_login_required
def compare():

    comparison = None
    error = None

    with get_db() as db:

        if session.get("admin_logged_in"):

            records = db.execute("""
                SELECT id, username, score, assessment, created_at
                FROM analyses
                ORDER BY id DESC
            """).fetchall()

        else:

            records = db.execute("""
                SELECT id, username, score, assessment, created_at
                FROM analyses
                WHERE user_id = ?
                ORDER BY id DESC
            """, (session["user_id"],)).fetchall()

        if request.method == "POST":

            try:

                first_id = int(request.form.get("profile_one"))
                second_id = int(request.form.get("profile_two"))

                if first_id == second_id:
                    raise ValueError(
                        "Choose two different analyses."
                    )

                first = db.execute(
                    "SELECT * FROM analyses WHERE id = ?",
                    (first_id,)
                ).fetchone()

                second = db.execute(
                    "SELECT * FROM analyses WHERE id = ?",
                    (second_id,)
                ).fetchone()

                if (
                    not can_access_analysis(first)
                    or not can_access_analysis(second)
                ):
                    raise ValueError(
                        "Selected analysis was not found."
                    )

                comparison = {
                    "first": first,
                    "second": second
                }

            except (ValueError, TypeError):
                error = "Please select two valid analyses."

    return render_template(
        "compare.html",
        records=records,
        comparison=comparison,
        error=error
    )


# =========================================================
# 16. ADMIN ANALYTICS
# =========================================================

@app.route("/analytics")
@login_required
def analytics():

    with get_db() as db:

        total = db.execute(
            "SELECT COUNT(*) FROM analyses"
        ).fetchone()[0]

        more_patterns = db.execute(
            "SELECT COUNT(*) FROM analyses WHERE prediction = 1"
        ).fetchone()[0]

        fewer_patterns = db.execute(
            "SELECT COUNT(*) FROM analyses WHERE prediction = 0"
        ).fetchone()[0]

        monthly = db.execute("""
            SELECT substr(created_at, 1, 7) AS month,
                   COUNT(*) AS total
            FROM analyses
            GROUP BY month
            ORDER BY month DESC
            LIMIT 12
        """).fetchall()

        recent = db.execute("""
            SELECT * FROM analyses
            ORDER BY id DESC
            LIMIT 10
        """).fetchall()

        user_count = db.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

    return render_template(
        "analytics.html",
        total=total,
        more_patterns=more_patterns,
        fewer_patterns=fewer_patterns,
        monthly=monthly,
        recent=recent,
        user_count=user_count
    )


# =========================================================
# 17. EVIDENCE VALIDATION
# =========================================================

def allowed_file(filename):

    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in ALLOWED_EXTENSIONS
    )


def valid_image_content(filepath):

    try:

        with open(filepath, "rb") as file:
            header = file.read(8)

        is_jpeg = header.startswith(b"\xff\xd8\xff")
        is_png = header.startswith(b"\x89PNG\r\n\x1a\n")

        return is_jpeg or is_png

    except OSError:
        return False


# =========================================================
# 18. EVIDENCE UPLOAD
# =========================================================

@app.route("/upload-evidence", methods=["POST"])
@any_login_required
def upload_evidence():

    uploaded = request.files.get("evidence")

    if not uploaded or not uploaded.filename:
        flash("Please choose an image.", "error")
        return redirect(url_for("evidence_history"))

    original_name = secure_filename(uploaded.filename)

    if not original_name or not allowed_file(original_name):
        flash(
            "Only JPG, JPEG and PNG images are allowed.",
            "error"
        )
        return redirect(url_for("evidence_history"))

    analysis_id = request.form.get(
        "analysis_id", ""
    ).strip()

    linked_id = None

    if analysis_id:

        if not analysis_id.isdigit():
            flash("Invalid analysis selection.", "error")
            return redirect(url_for("evidence_history"))

        linked_id = int(analysis_id)

        with get_db() as db:

            analysis = db.execute(
                "SELECT * FROM analyses WHERE id = ?",
                (linked_id,)
            ).fetchone()

        if not can_access_analysis(analysis):
            flash(
                "You cannot attach evidence to this analysis.",
                "error"
            )
            return redirect(url_for("evidence_history"))

    extension = original_name.rsplit(".", 1)[1].lower()
    stored_name = f"{uuid.uuid4().hex}.{extension}"

    destination = os.path.join(
        UPLOAD_FOLDER, stored_name
    )

    uploaded.save(destination)

    if not valid_image_content(destination):

        os.remove(destination)

        flash(
            "The uploaded file is not a valid JPG or PNG image.",
            "error"
        )

        return redirect(url_for("evidence_history"))

    uploaded_at = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    with get_db() as db:

        db.execute("""
            INSERT INTO evidence (
                analysis_id,
                filename,
                original_name,
                uploaded_at,
                user_id
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            linked_id,
            stored_name,
            original_name,
            uploaded_at,
            current_user_id()
        ))

    flash("Evidence uploaded successfully.", "success")

    if linked_id:
        return redirect(
            url_for("report", report_id=linked_id)
        )

    return redirect(url_for("evidence_history"))


# =========================================================
# 19. EVIDENCE HISTORY
# =========================================================

@app.route("/evidence-history")
@any_login_required
def evidence_history():

    with get_db() as db:

        if session.get("admin_logged_in"):

            records = db.execute("""
                SELECT evidence.*,
                       analyses.username,
                       analyses.id AS linked_analysis_id
                FROM evidence
                LEFT JOIN analyses
                ON evidence.analysis_id = analyses.id
                ORDER BY evidence.id DESC
            """).fetchall()

        else:

            records = db.execute("""
                SELECT evidence.*,
                       analyses.username,
                       analyses.id AS linked_analysis_id
                FROM evidence
                LEFT JOIN analyses
                ON evidence.analysis_id = analyses.id
                WHERE evidence.user_id = ?
                ORDER BY evidence.id DESC
            """, (session["user_id"],)).fetchall()

    return render_template(
        "evidence_history.html",
        records=records
    )


# =========================================================
# 20. VIEW EVIDENCE
# =========================================================

@app.route("/evidence/<filename>")
@any_login_required
def view_evidence(filename):

    safe_name = secure_filename(filename)

    if safe_name != filename:
        abort(404)

    extension = filename.rsplit(".", 1)[-1].lower()

    if extension not in ALLOWED_EXTENSIONS:
        abort(404)

    with get_db() as db:

        if session.get("admin_logged_in"):

            record = db.execute(
                "SELECT id FROM evidence WHERE filename = ?",
                (filename,)
            ).fetchone()

        else:

            record = db.execute("""
                SELECT id FROM evidence
                WHERE filename = ? AND user_id = ?
            """, (
                filename,
                session["user_id"]
            )).fetchone()

    if not record:
        abort(404)

    return send_from_directory(
        UPLOAD_FOLDER,
        filename,
        as_attachment=False
    )


# =========================================================
# 21. ABOUT PAGE
# =========================================================

@app.route("/about")
@any_login_required
def about():

    return render_template("about.html")


# =========================================================
# 22. CYBER SAFETY CENTER
# =========================================================

@app.route("/safety")
@any_login_required
def safety():

    helplines = [
        {
            "name": "National Cyber Crime Helpline",
            "number": "1930",
            "description": "Cybercrime reporting assistance."
        },
        {
            "name": "Emergency Response",
            "number": "112",
            "description": "Emergency police and response assistance."
        },
        {
            "name": "Women Helpline",
            "number": "181",
            "description": "Women in distress can seek support."
        },
        {
            "name": "Child Helpline",
            "number": "1098",
            "description": "Support for children in need."
        },
        {
            "name": "Legal Aid",
            "number": "15100",
            "description": "Legal aid assistance."
        }
    ]

    return render_template(
        "safety.html",
        helplines=helplines
    )


# =========================================================
# 23. ERROR HANDLERS
# =========================================================

@app.errorhandler(404)
def page_not_found(error):
    return render_template("about.html"), 404


@app.errorhandler(413)
def file_too_large(error):
    return "File too large. Maximum upload size is 5 MB.", 413


@app.errorhandler(500)
def server_error(error):
    app.logger.exception("Internal server error.")
    return "An internal error occurred. Please try again.", 500


# =========================================================
# 24. APPLICATION START
# =========================================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
