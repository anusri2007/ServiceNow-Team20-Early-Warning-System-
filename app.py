import sqlite3
import hashlib
import secrets
import re
from pathlib import Path

import streamlit as st
import pandas as pd
import plotly.express as px

# =========================================================
# CONFIGURATION
# =========================================================
st.set_page_config(
    page_title="EduPulse | Early Warning System",
    page_icon="🎓",
    layout="wide",
)

DB_PATH = Path(__file__).with_name("edupulse.db")
PBKDF2_ITERATIONS = 310_000

# Load the existing stylesheet if it is present.
css_path = Path(__file__).with_name("style.css")
if css_path.exists():
    st.markdown(
        f"<style>{css_path.read_text(encoding='utf-8')}</style>",
        unsafe_allow_html=True,
    )

# =========================================================
# DATABASE AND AUTHENTICATION
# =========================================================
def get_connection():
    return sqlite3.connect(DB_PATH, check_same_thread=False)


def init_database():
    """Create the users table if it does not already exist."""
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.commit()


def hash_password(password, salt):
    """Hash a password with PBKDF2-HMAC-SHA256 and a unique salt."""
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        PBKDF2_ITERATIONS,
    )
    return digest.hex()


def create_user(full_name, email, password):
    """Create a new account. Returns (success, message)."""
    salt = secrets.token_hex(16)
    password_hash = hash_password(password, salt)

    try:
        with get_connection() as conn:
            conn.execute(
                """
                INSERT INTO users (full_name, email, password_hash, salt)
                VALUES (?, ?, ?, ?)
                """,
                (full_name.strip(), email.strip().lower(), password_hash, salt),
            )
            conn.commit()
        return True, "Account created successfully. Please log in."
    except sqlite3.IntegrityError:
        return False, "An account with this email already exists."
    except sqlite3.Error:
        return False, "Unable to create the account. Please try again."


def authenticate_user(email, password):
    """Check credentials and return the user record when valid."""
    try:
        with get_connection() as conn:
            row = conn.execute(
                """
                SELECT id, full_name, email, password_hash, salt
                FROM users
                WHERE email = ? COLLATE NOCASE
                """,
                (email.strip().lower(),),
            ).fetchone()
    except sqlite3.Error:
        return None

    if row is None:
        return None

    user_id, full_name, user_email, saved_hash, salt = row
    entered_hash = hash_password(password, salt)

    if secrets.compare_digest(entered_hash, saved_hash):
        return {
            "id": user_id,
            "full_name": full_name,
            "email": user_email,
        }
    return None


def valid_email(email):
    return re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email.strip()) is not None


init_database()

# =========================================================
# SESSION STATE
# =========================================================
if "authenticated" not in st.session_state:
    st.session_state.authenticated = False

if "user" not in st.session_state:
    st.session_state.user = None

if "students" not in st.session_state:
    st.session_state.students = []

if "next_id" not in st.session_state:
    st.session_state.next_id = 1001


def logout():
    st.session_state.authenticated = False
    st.session_state.user = None
    st.session_state.students = []
    st.session_state.next_id = 1001
    st.rerun()


# =========================================================
# LOGIN / SIGNUP SCREEN
# =========================================================
def show_auth_page():
    st.markdown(
        """
        <div style="text-align:center;padding:28px 0 10px">
            <div style="font-size:52px">🎓</div>
            <h1 style="margin-bottom:4px">EduPulse</h1>
            <p style="color:gray">Student Early Warning &amp; Support System</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    left, center, right = st.columns([1, 1.25, 1])
    with center:
        login_tab, signup_tab = st.tabs(["Login", "Create Account"])

        with login_tab:
            st.subheader("Welcome back")
            st.write("Log in to continue to your dashboard.")

            with st.form("login_form"):
                login_email = st.text_input(
                    "Email address",
                    placeholder="you@example.com",
                    key="login_email",
                )
                login_password = st.text_input(
                    "Password",
                    type="password",
                    placeholder="Enter your password",
                    key="login_password",
                )
                login_submit = st.form_submit_button(
                    "Login",
                    use_container_width=True,
                    type="primary",
                )

            if login_submit:
                if not login_email.strip() or not login_password:
                    st.error("Please enter both email and password.")
                elif not valid_email(login_email):
                    st.error("Please enter a valid email address.")
                else:
                    user = authenticate_user(login_email, login_password)
                    if user:
                        st.session_state.authenticated = True
                        st.session_state.user = user
                        st.success("Login successful.")
                        st.rerun()
                    else:
                        st.error("Invalid email or password.")

        with signup_tab:
            st.subheader("Create your EduPulse account")
            st.write("Register to access student monitoring tools.")

            with st.form("signup_form"):
                full_name = st.text_input(
                    "Full name",
                    placeholder="Enter your full name",
                    key="signup_name",
                )
                signup_email = st.text_input(
                    "Email address",
                    placeholder="you@example.com",
                    key="signup_email",
                )
                signup_password = st.text_input(
                    "Password",
                    type="password",
                    placeholder="At least 8 characters",
                    key="signup_password",
                )
                confirm_password = st.text_input(
                    "Confirm password",
                    type="password",
                    placeholder="Re-enter your password",
                    key="confirm_password",
                )
                signup_submit = st.form_submit_button(
                    "Create Account",
                    use_container_width=True,
                    type="primary",
                )

            if signup_submit:
                if not full_name.strip() or not signup_email.strip():
                    st.error("Please fill in your name and email address.")
                elif not valid_email(signup_email):
                    st.error("Please enter a valid email address.")
                elif len(signup_password) < 8:
                    st.error("Password must contain at least 8 characters.")
                elif not re.search(r"[A-Za-z]", signup_password) or not re.search(
                    r"\d", signup_password
                ):
                    st.error("Use a password containing at least one letter and one number.")
                elif signup_password != confirm_password:
                    st.error("Passwords do not match.")
                else:
                    success, message = create_user(
                        full_name, signup_email, signup_password
                    )
                    if success:
                        st.success(message)
                    else:
                        st.error(message)

    st.markdown(
        "<p style='text-align:center;color:gray;font-size:12px'>"
        "EduPulse | Secure account access</p>",
        unsafe_allow_html=True,
    )


# Keep all application pages behind authentication.
if not st.session_state.authenticated:
    show_auth_page()
    st.stop()


# =========================================================
# APPLICATION FUNCTIONS
# =========================================================
def calculate_risk(attendance, marks):
    if attendance < 65 or marks < 50:
        return "High"
    elif attendance < 75 or marks < 65:
        return "Medium"
    return "Low"


def get_data():
    return pd.DataFrame(st.session_state.students)


def metric_card(label, value, note):
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-label">{label}</div>
            <div class="metric-value">{value}</div>
            <div class="metric-note">{note}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


# =========================================================
# SIDEBAR
# =========================================================
with st.sidebar:
    st.markdown(
        """
        <div style="padding:15px 5px 25px">
            <div style="font-size:38px">🎓</div>
            <h2 style="color:white;margin:0">EduPulse</h2>
            <p>STUDENT EARLY WARNING SYSTEM</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.caption(f"Signed in as: {st.session_state.user['full_name']}")
    st.caption(st.session_state.user["email"])

    if st.button("Logout", use_container_width=True):
        logout()

    st.divider()
    st.caption("MAIN MENU")

    page = st.radio(
        "Navigation",
        [
            "Dashboard",
            "Add Student",
            "Student Records",
            "Risk Monitoring",
            "Early Alerts",
            "Analytics",
        ],
        label_visibility="collapsed",
    )

    st.divider()
    st.caption("Academic monitoring and student support")


# =========================================================
# HEADER AND CALCULATIONS
# =========================================================
st.markdown(
    f"""
    <div style="margin-bottom:20px">
        <h1 style="font-size:27px;margin-bottom:5px">{page}</h1>
        <p style="font-size:13px">EduPulse / {page}</p>
    </div>
    """,
    unsafe_allow_html=True,
)

df = get_data()
total = len(df)

high = len(df[df["Risk"] == "High"]) if total else 0
medium = len(df[df["Risk"] == "Medium"]) if total else 0
low = len(df[df["Risk"] == "Low"]) if total else 0

avg_attendance = round(df["Attendance"].mean(), 1) if total else 0
avg_marks = round(df["Marks"].mean(), 1) if total else 0


# =========================================================
# DASHBOARD
# =========================================================
if page == "Dashboard":
    st.markdown(
        """
        <div class="hero">
            <h2>Welcome to EduPulse 👋</h2>
            <p>
                Monitor academic performance, identify students at risk,
                and provide timely support.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        metric_card("TOTAL STUDENTS", total, "Registered students")
    with c2:
        metric_card("HIGH RISK", high, "Require immediate attention")
    with c3:
        metric_card("AVG. ATTENDANCE", f"{avg_attendance}%", "Overall attendance")
    with c4:
        metric_card("AVG. MARKS", f"{avg_marks}%", "Academic performance")

    st.markdown(
        '<div class="section-title">Academic Overview</div>',
        unsafe_allow_html=True,
    )

    if total:
        left, right = st.columns(2)

        with left:
            st.markdown('<div class="panel">', unsafe_allow_html=True)
            st.subheader("Student Risk Distribution")
            risk_df = pd.DataFrame(
                {
                    "Risk": ["High", "Medium", "Low"],
                    "Students": [high, medium, low],
                }
            )
            fig = px.pie(
                risk_df,
                names="Risk",
                values="Students",
                hole=0.65,
                color="Risk",
                color_discrete_map={
                    "High": "#e45b61",
                    "Medium": "#f2b84b",
                    "Low": "#36b987",
                },
            )
            fig.update_layout(
                margin=dict(t=10, b=10, l=10, r=10),
                paper_bgcolor="white",
                legend_title_text="",
            )
            st.plotly_chart(fig, use_container_width=True)
            st.markdown("</div>", unsafe_allow_html=True)

        with right:
            st.markdown('<div class="panel">', unsafe_allow_html=True)
            st.subheader("Attendance and Marks")
            fig2 = px.bar(
                df,
                x="Name",
                y=["Attendance", "Marks"],
                barmode="group",
                color_discrete_sequence=["#4169e1", "#36b987"],
            )
            fig2.update_layout(
                margin=dict(t=10, b=10, l=10, r=10),
                paper_bgcolor="white",
                legend_title_text="",
                xaxis_title="Student",
                yaxis_title="Percentage",
            )
            st.plotly_chart(fig2, use_container_width=True)
            st.markdown("</div>", unsafe_allow_html=True)

        st.markdown(
            '<div class="section-title">Students Requiring Attention</div>',
            unsafe_allow_html=True,
        )
        attention = df[df["Risk"].isin(["High", "Medium"])]
        st.dataframe(attention, use_container_width=True, hide_index=True)

        if high:
            st.warning(f"{high} high-risk students need immediate academic support.")
        else:
            st.success("No high-risk students currently.")
    else:
        st.info("No students have been added yet. Open 'Add Student' to enter student details.")


# =========================================================
# ADD STUDENT
# =========================================================
elif page == "Add Student":
    st.title("Register a New Student")
    st.write(
        "Enter the student's academic details below. "
        "The system will automatically calculate the risk level."
    )
    st.markdown("### Student Information")

    with st.form("student_registration", clear_on_submit=True):
        col1, col2 = st.columns(2)

        with col1:
            name = st.text_input("Full Name *", placeholder="Enter student name")
            roll = st.text_input("Roll Number", placeholder="Enter roll number")
            course = st.selectbox(
                "Course",
                [
                    "Computer Science",
                    "Information Technology",
                    "Electronics",
                    "Mechanical Engineering",
                    "Civil Engineering",
                    "Other",
                ],
            )

        with col2:
            email = st.text_input(
                "Email Address",
                placeholder="student@example.com",
            )
            attendance = st.number_input(
                "Attendance (%)", min_value=0, max_value=100, value=80
            )
            marks = st.number_input(
                "Academic Marks (%)", min_value=0, max_value=100, value=70
            )

        submit = st.form_submit_button(
            "➕ Register Student",
            use_container_width=True,
        )

        if submit:
            if not name.strip():
                st.error("Please enter the student's name.")
            elif email.strip() and not valid_email(email):
                st.error("Please enter a valid student email address.")
            else:
                risk = calculate_risk(attendance, marks)
                student = {
                    "ID": st.session_state.next_id,
                    "Roll Number": roll.strip(),
                    "Name": name.strip(),
                    "Email": email.strip(),
                    "Course": course,
                    "Attendance": attendance,
                    "Marks": marks,
                    "Risk": risk,
                    "Support Status": "Pending" if risk != "Low" else "Monitoring",
                }
                st.session_state.students.append(student)
                st.session_state.next_id += 1
                st.success(f"{name} registered successfully! Risk level: {risk}")

    st.markdown("---")
    st.subheader("Risk Calculation Rules")
    a, b, c = st.columns(3)
    with a:
        st.error("HIGH RISK\n\nAttendance below 65% OR marks below 50%")
    with b:
        st.warning("MEDIUM RISK\n\nAttendance below 75% OR marks below 65%")
    with c:
        st.success("LOW RISK\n\nAll other students")


# =========================================================
# STUDENT RECORDS
# =========================================================
elif page == "Student Records":
    st.title("All Student Records")

    if total:
        search = st.text_input("🔍 Search by student name or roll number")
        filtered = df.copy()

        if search:
            filtered = filtered[
                filtered["Name"].str.contains(search, case=False, na=False)
                | filtered["Roll Number"].str.contains(search, case=False, na=False)
            ]

        st.dataframe(filtered, use_container_width=True, hide_index=True)

        csv_data = df.to_csv(index=False).encode("utf-8")
        st.download_button(
            "📥 Download Student Records",
            data=csv_data,
            file_name="student_records.csv",
            mime="text/csv",
        )
        st.caption(
            "Student records are held in the current Streamlit session in this version."
        )
    else:
        st.info("No student records found. Please register students first.")


# =========================================================
# RISK MONITORING
# =========================================================
elif page == "Risk Monitoring":
    st.title("Academic Risk Monitoring")
    c1, c2, c3 = st.columns(3)
    c1.metric("High Risk", high)
    c2.metric("Medium Risk", medium)
    c3.metric("Low Risk", low)

    if total:
        selected = st.selectbox(
            "Filter by risk level", ["All", "High", "Medium", "Low"]
        )
        filtered = df.copy()
        if selected != "All":
            filtered = filtered[filtered["Risk"] == selected]
        st.dataframe(filtered, use_container_width=True, hide_index=True)
    else:
        st.info("Register students to monitor academic risk.")


# =========================================================
# EARLY ALERTS
# =========================================================
elif page == "Early Alerts":
    st.title("Early Warning Notifications")

    if total:
        alerts = df[df["Risk"].isin(["High", "Medium"])]

        if alerts.empty:
            st.success("No active academic alerts.")

        for _, student in alerts.iterrows():
            if student["Risk"] == "High":
                st.error(
                    f"🚨 HIGH RISK: {student['Name']} | "
                    f"Attendance: {student['Attendance']}% | "
                    f"Marks: {student['Marks']}%"
                )
                st.caption(
                    "Action: Arrange immediate counselling and academic support."
                )
            else:
                st.warning(
                    f"⚠️ MEDIUM RISK: {student['Name']} | "
                    f"Attendance: {student['Attendance']}% | "
                    f"Marks: {student['Marks']}%"
                )
                st.caption(
                    "Action: Arrange regular mentoring and progress checks."
                )
    else:
        st.info("No student data available.")


# =========================================================
# ANALYTICS
# =========================================================
elif page == "Analytics":
    st.title("Academic Performance Analytics")

    if total:
        c1, c2 = st.columns(2)
        c1.metric("Average Attendance", f"{avg_attendance}%")
        c2.metric("Average Marks", f"{avg_marks}%")

        st.subheader("Attendance vs Marks")
        fig = px.scatter(
            df,
            x="Attendance",
            y="Marks",
            color="Risk",
            hover_name="Name",
            color_discrete_map={
                "High": "#e45b61",
                "Medium": "#f2b84b",
                "Low": "#36b987",
            },
        )
        fig.update_layout(
            paper_bgcolor="white",
            plot_bgcolor="white",
            xaxis_title="Attendance (%)",
            yaxis_title="Marks (%)",
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("Register students to view analytics.")


# =========================================================
# FOOTER
# =========================================================
st.markdown("---")
st.markdown(
    "<p style='text-align:center;font-size:11px'>"
    "EduPulse | Student Early Warning &amp; Support System"
    "</p>",
    unsafe_allow_html=True,
)
