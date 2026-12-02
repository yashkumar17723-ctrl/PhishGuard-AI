from __future__ import annotations

import streamlit as st

from ml.ml_service import analyze_email
from ml.url_extractor import extract_urls

st.set_page_config(
    page_title="PhishGuard AI | Email Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# Load the local stylesheet without changing any existing ML/backend files.
css_path = "assets/style.css"
try:
    with open(css_path, "r", encoding="utf-8") as css_file:
        st.markdown(f"<style>{css_file.read()}</style>", unsafe_allow_html=True)
except OSError:
    st.warning("Could not load assets/style.css. Keep the assets folder beside app.py.")

st.markdown(
    """
    <div class="topbar">
      <a class="brand" href="#home"><span class="brand-shield">⬟</span> PhishGuard <b>AI</b></a>
      <nav class="navlinks">
        <a href="#product">PRODUCT</a><a href="#technology">TECHNOLOGY</a>
        <a href="#about">ABOUT</a><a href="#support">SUPPORT</a>
      </nav>
      <a class="nav-cta" href="#scanner">ANALYSE EMAIL <span>→</span></a>
    </div>
    """,
    unsafe_allow_html=True,
)

st.markdown('<div id="home"></div>', unsafe_allow_html=True)
st.markdown(
    """
    <section class="hero">
      <div class="hero-copy">
        <div class="eyebrow"><i></i> AI-POWERED EMAIL SECURITY</div>
        <h1>Detect<br><em>Phishing</em><br>Threats.</h1>
        <p>Protect your digital world with intelligent email analysis. PhishGuard AI
        identifies phishing, spam and suspicious messages before they reach you.</p>
        <div class="hero-actions">
          <a class="primary-link" href="#scanner">Analyse an Email <span>→</span></a>
          <a class="secondary-link" href="#how-it-works">▶ &nbsp;How it Works</a>
        </div>
      </div>
      <div class="hero-art" aria-label="Three-dimensional shield, padlock and protected email illustration">
        <div class="orbit orbit-one"></div><div class="orbit orbit-two"></div>
        <div class="orbit orbit-three"></div>
        <div class="back-shield shield-a"></div><div class="back-shield shield-b"></div>
        <div class="mail">
          <div class="mail-flap"></div><div class="mail-fold left"></div><div class="mail-fold right"></div>
        </div>
        <div class="shield">
          <div class="shield-inner">
            <div class="lock-shackle"></div>
            <div class="lock-body"><span></span></div>
          </div>
        </div>
        <div class="signal signal-one"><b>✉</b><span><strong>Email Analysis</strong><small>MESSAGE INSPECTION</small></span></div>
        <div class="signal signal-two"><b>AI</b><span><strong>AI Detection</strong><small>ML THREAT SCANNING</small></span></div>
        <div class="signal signal-three"><b>✓</b><span><strong>Threat Protection</strong><small>ACTIVE SECURITY</small></span></div>
        <div class="particle p1"></div><div class="particle p2"></div><div class="particle p3"></div>
      </div>
    </section>
    <section class="feature-strip">
      <div><b>ϟ</b><span><strong>AI POWERED</strong><small>INTELLIGENT ANALYSIS</small></span></div>
      <div><b>⬟</b><span><strong>REAL-TIME</strong><small>THREAT DETECTION</small></span></div>
      <div><b>◇</b><span><strong>HIGH ACCURACY</strong><small>ML-BASED CLASSIFICATION</small></span></div>
      <div><b>♙</b><span><strong>PRIVACY FIRST</strong><small>YOUR DATA STAYS SECURE</small></span></div>
    </section>
    """,
    unsafe_allow_html=True,
)

st.markdown('<div id="product"></div>', unsafe_allow_html=True)
st.markdown(
    """
    <section class="section-intro">
      <div class="eyebrow"><i></i> PRODUCT</div>
      <h2>Email threat analysis,<br><em>made explainable.</em></h2>
      <p>Inspect a message with the project's existing TF-IDF + Logistic Regression model
      and URL-risk triage logic. Results below come from the repository's ML service.</p>
    </section>
    """,
    unsafe_allow_html=True,
)

st.markdown('<div id="scanner"></div>', unsafe_allow_html=True)
st.markdown(
    '<div class="section-kicker">01 / LIVE SCANNER</div><h2 class="streamlit-heading">Analyse an email</h2>',
    unsafe_allow_html=True,
)

SAMPLES = {
    "Choose a sample…": {"sender": "", "subject": "", "body": ""},
    "Sample phishing email": {
        "sender": "security-alert@example-mail.test",
        "subject": "Urgent: Verify your account immediately",
        "body": "Your account will be suspended today. Verify your account and confirm your password at https://bit.ly/verify-account immediately.",
    },
    "Sample safe email": {
        "sender": "newsletter@example.org",
        "subject": "Your weekly community newsletter",
        "body": "Hello, here is the weekly community update. The next meeting is on Friday at 10 AM. Thank you for being part of our community.",
    },
}

sample_choice = st.selectbox("Load a sample message", list(SAMPLES.keys()))
sample = SAMPLES[sample_choice]

with st.form("email_scan_form", clear_on_submit=False):
    sender = st.text_input("Sender email (display/context only)", value=sample["sender"], placeholder="name@example.com")
    subject = st.text_input("Email subject", value=sample["subject"], placeholder="Enter the email subject")
    body = st.text_area("Email body", value=sample["body"], height=190, placeholder="Paste the email text or HTML here…")
    submitted = st.form_submit_button("⌕  ANALYSE EMAIL", use_container_width=True)

if submitted:
    if not subject.strip() and not body.strip():
        st.error("Enter an email subject or body before analysing.")
    else:
        with st.spinner("Scanning message with the PhishGuard ML model…"):
            try:
                # Sender is intentionally not passed: the existing stable service accepts subject and body only.
                st.session_state["phishguard_result"] = analyze_email(subject, body)
                st.session_state["phishguard_urls"] = extract_urls(f"{subject}\n{body}")
                st.session_state["phishguard_sender"] = sender
                st.session_state["phishguard_error"] = None
            except Exception as exc:
                st.session_state["phishguard_error"] = str(exc)
                st.session_state.pop("phishguard_result", None)

if st.session_state.get("phishguard_error"):
    st.error(f"Analysis could not be completed: {st.session_state['phishguard_error']}")

result = st.session_state.get("phishguard_result")
if result:
    verdict = str(result.get("verdict", "Unknown"))
    verdict_class = verdict.lower() if verdict.lower() in {"safe", "suspicious", "phishing"} else "unknown"
    probability = float(result.get("raw_phishing_probability", 0.0))
    risk_score = result.get("risk_score", probability * 100)
    reasons = result.get("reasons") or {}
    url_analysis = result.get("url_analysis") or {}
    urls = st.session_state.get("phishguard_urls", [])

    st.markdown(
        f'<div class="result-banner {verdict_class}"><div><span class="result-label">ANALYSIS VERDICT</span>'
        f'<h2>{verdict.upper()}</h2><p>{result.get("action_recommendation", "")}</p></div>'
        f'<div class="risk-number"><strong>{float(risk_score):.1f}<small>/100</small></strong>'
        f'<span>RAW MODEL RISK SCORE</span></div></div>',
        unsafe_allow_html=True,
    )
    c1, c2, c3 = st.columns(3)
    c1.metric("Model probability", f"{probability * 100:.2f}%")
    c2.metric("URLs extracted", int(url_analysis.get("url_count", len(urls))))
    c3.metric("Unique domains", int(url_analysis.get("unique_domain_count", 0)))
    st.caption("The model probability is uncalibrated. The risk score is the raw model probability × 100, not a verified real-world likelihood.")
    left, right = st.columns(2)
    with left:
        st.markdown("#### Detection reasons")
        text_reasons = reasons.get("text_signals") or []
        url_reasons = reasons.get("url_signals") or []
        if text_reasons or url_reasons:
            for item in text_reasons + url_reasons:
                st.markdown(f"- {item}")
        else:
            st.write("No additional explanation signals were emitted by the current backend.")
    with right:
        st.markdown("#### Extracted URLs")
        if urls:
            for url in urls:
                st.code(url, language=None)
        else:
            st.write("No URLs were found in the supplied subject/body.")
        st.markdown("#### URL indicators")
        st.write({
            "IP-based URL": bool(url_analysis.get("has_ip_url", 0)),
            "Shortened URL": bool(url_analysis.get("has_shortened_url", 0)),
            "Suspicious URL tokens": bool(url_analysis.get("has_suspicious_url_tokens", 0)),
        })
    st.caption(f"Model: {result.get('model', 'Existing PhishGuard model')}")

st.markdown('<div id="how-it-works"></div>', unsafe_allow_html=True)
st.markdown(
    """
    <section class="info-grid">
      <article><div class="section-kicker">02 / HOW IT WORKS</div><h3>From message to insight.</h3>
        <p><b>01 — Clean</b><br>Subject and body are cleaned using the existing preprocessing module.</p>
        <p><b>02 — Classify</b><br>The saved TF-IDF + Logistic Regression pipeline estimates phishing probability.</p>
        <p><b>03 — Triage</b><br>URL indicators and model probability feed the existing three-tier risk engine.</p>
      </article>
      <article id="technology"><div class="section-kicker">03 / TECHNOLOGY</div><h3>Built on your existing ML pipeline.</h3>
        <p>TF-IDF + Logistic Regression · Python · scikit-learn · URL lexical analysis · explainable risk triage.</p>
        <p>The scanner calls <code>analyze_email(subject, body)</code> directly. It does not invent an API endpoint or a separate backend.</p>
      </article>
      <article id="about"><div class="section-kicker">04 / ABOUT</div><h3>PhishGuard AI</h3>
        <p>An academic email-security project that helps users inspect suspicious messages and understand the indicators surfaced by its machine-learning pipeline.</p>
      </article>
    </section>
    """,
    unsafe_allow_html=True,
)

# SUPPORT CENTRE
# This section uses Streamlit components so the FAQ and issue-report form are functional.
st.markdown('<div id="support"></div>', unsafe_allow_html=True)
st.markdown(
    """
    <div class="section-kicker">05 / SUPPORT CENTRE</div>
    <h2 class="streamlit-heading">How can we help?</h2>
    <p class="support-intro">
      Find guidance for analysing emails, understanding results and resolving common scanner issues.
    </p>
    """,
    unsafe_allow_html=True,
)

support_left, support_right = st.columns(2, gap="large")

with support_left:
    st.markdown("### Frequently asked questions")

    with st.expander("How do I analyse an email?", expanded=True):
        st.write(
            "Open the Live Scanner, enter the email subject and body, then select "
            "**ANALYSE EMAIL**. The result panel displays the verdict, model probability, "
            "risk score and any URL indicators returned by the existing PhishGuard ML service."
        )

    with st.expander("What do SAFE, SUSPICIOUS and PHISHING mean?"):
        st.write(
            "**SAFE** means the current model and triage engine did not identify prominent "
            "phishing indicators. **SUSPICIOUS** means caution is recommended. "
            "**PHISHING** means the message was classified as high risk. These are model "
            "outputs, not guarantees; verify important requests through the organisation's "
            "official website or contact channel."
        )

    with st.expander("What does model probability mean?"):
        st.write(
            "It is the probability score produced by the current model. In this project it "
            "is uncalibrated, so it should not be interpreted as a verified real-world "
            "likelihood or as the overall accuracy of the system."
        )

    with st.expander("Is the sender address used by the model?"):
        st.write(
            "In the current integration, the sender field is displayed for context only. "
            "The scanner passes the email subject and body to "
            "`analyze_email(subject, body)`; the sender address is not passed to that service."
        )

with support_right:
    st.markdown("### Troubleshooting")

    with st.expander("The scanner says the email is empty"):
        st.write(
            "Enter at least an email subject or an email body. The sender address alone "
            "is not analysed."
        )

    with st.expander("The analysis could not be completed"):
        st.write(
            "Check that the Streamlit app is running, the virtual environment is active, "
            "and the existing ML model files are present. Review the VS Code terminal for "
            "the detailed error, then restart with `streamlit run app.py`."
        )

    with st.expander("A normal email is marked suspicious"):
        st.write(
            "Machine-learning predictions can produce false positives and false negatives. "
            "Review the detection reasons and URL indicators, and do not treat one result "
            "as definitive proof. If needed, verify the message through an official channel."
        )

    with st.expander("The page layout looks incorrect"):
        st.write(
            "Refresh the browser. If the issue remains, check that `assets/style.css` is "
            "present beside `app.py` and that the browser window is wide enough."
        )

st.markdown("### Report an issue")
st.write(
    "Describe a problem with the scanner or website. This form prepares a report you can "
    "copy into your project team's preferred communication channel. It does not send "
    "information to an external support service."
)

with st.form("phishguard_support_form", clear_on_submit=False):
    support_name = st.text_input("Your name (optional)", placeholder="Enter your name")
    support_category = st.selectbox(
        "Issue category",
        [
            "Scanner / email analysis",
            "Incorrect or unexpected result",
            "Navigation or button",
            "Display / mobile layout",
            "Other",
        ],
    )
    support_description = st.text_area(
        "Describe the issue",
        height=120,
        placeholder="What happened? What did you expect to happen?",
    )
    support_submitted = st.form_submit_button("PREPARE ISSUE REPORT", use_container_width=True)

if support_submitted:
    if not support_description.strip():
        st.error("Please describe the issue before preparing the report.")
        st.session_state.pop("phishguard_support_report", None)
    else:
        report_lines = [
            "PhishGuard AI — Support Issue Report",
            f"Category: {support_category}",
            f"Name: {support_name.strip() or 'Not provided'}",
            "",
            "Issue description:",
            support_description.strip(),
        ]
        st.session_state["phishguard_support_report"] = "\n".join(report_lines)

if st.session_state.get("phishguard_support_report"):
    st.success("Your issue report is ready. Copy it and share it with your project team.")
    st.code(st.session_state["phishguard_support_report"], language="text")


st.markdown(
    """
    <footer>
      <span class="brand">⬟ PhishGuard <b>AI</b></span>
      <span>EMAIL SECURITY · EXPLAINABLE ML · PRIVACY FIRST</span>
      <span>Educational project — verify important messages through official channels.</span>
    </footer>
    """,
    unsafe_allow_html=True,
)
