# ከለላሽ · SafeSpace
Welcome page, sign-up/sign-in, safety & self-worth info page, AI message checker, and a private SHA-256 evidence vault.

## Run (macOS)
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --port 8000
```
Second terminal:
```bash
cd frontend
python3 -m http.server 3000
```
Open http://localhost:3000

## Notes
- Data lives in `backend/safespace_v2.db` (new file; old data is not carried over).
- Set `SAFESPACE_SECRET` to a long random string before any real deployment.
- Hotlines on the Info page (991, 7711, 6388) were checked against public sources; confirm them locally before launch.
- Have a native Amharic speaker review the Amharic text.

## Hackathon demo: tamper detection
1. Check a message, attach a screenshot, press **Save and timestamp**.
2. Open **Evidence vault**, press **Verify integrity** → green "Unchanged".
3. Alter the saved file: `echo x >> backend/vault_files/<the file>`
4. Press **Verify integrity** again → red "Altered since capture".

## Languages & privacy
- **አማርኛ / English** toggle in the top bar (the choice is remembered).
- **Quick exit** button, or press **Esc twice** to leave instantly.
- **Delete my account and all data** at the bottom of the vault removes the account, records and saved files.

## 3-minute pitch flow
1. Welcome page: the problem and the name ከለላሽ.
2. Sign up, then paste a threatening message: category, risk, highlighted trigger words, safety steps, hotlines.
3. Save it with a screenshot: time + SHA-256 fingerprint.
4. Vault → **Verify integrity** (green) → alter the file → verify again (red).
5. Switch to አማርኛ, show the Info page and hotlines, then **Delete my account** to prove user control.
