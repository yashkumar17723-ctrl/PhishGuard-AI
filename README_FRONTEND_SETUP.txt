PHISHGUARD AI — FRONTEND ADDITIONS

Files:
- app.py: Streamlit UI. Imports the existing `analyze_email(subject, body)` ML service.
- assets/style.css: responsive charcoal/teal styling and CSS-built shield/envelope/lock hero illustration.
- requirements_addition.txt: add Streamlit to the existing environment.

IMPORTANT:
1. Copy app.py into the repository root (same level as ml/, models/, tests/).
2. Copy the assets/ folder into the repository root.
3. Do NOT replace the existing requirements.txt. Add `streamlit` as a new line.
4. Keep the existing ml/ and models/ folders unchanged.
5. Run: `streamlit run app.py`

Integration notes:
- The existing ML service accepts subject and body only. Sender is collected for UI context but is not passed to the model.
- The UI separately calls the existing URL extractor to list URLs; the ML service's probability remains uncalibrated.
- The current backend does not emit token-level highlights or individual per-URL verdicts, so the UI does not fabricate them.
