# QAS-9 Self-descriptiveness: hallway usability test

**Target:** at least 4 of 5 users save a generated password in the vault in 60 seconds or less, without help.

This measurement needs real people, so it cannot be scripted. Run it with 5 colleagues who have never used VaultKeeper.

## Setup (before each participant)

1. Start the stack (`docker compose up -d`) and create an account for the participant in advance, already logged in (password and TOTP done), with an empty vault. The test is about the generator and the vault, not about enrolment.
2. Open <https://localhost:8443/vault> in a browser and hand over the keyboard.
3. Have a stopwatch ready (a phone is fine).

## Task (read it aloud, word for word)

> "You are creating an account on a new website. Use VaultKeeper to generate a strong password and save it in your vault under the name *My new site*. Tell me when you think you are done."

Start the stopwatch when you finish reading. Stop it when the entry *My new site* with a generated password appears in the vault list. Do not help; if the participant asks, answer "do what you would do at home". Stop at 3 minutes (counts as failure).

## Results

| # | Participant (initials, background) | Time (s) | Success ≤ 60 s | Remarks (hesitations, wrong clicks, comments) |
|---|-----------------------------------|----------|----------------|-----------------------------------------------|
| 1 |                                   |          |                |                                               |
| 2 |                                   |          |                |                                               |
| 3 |                                   |          |                |                                               |
| 4 |                                   |          |                |                                               |
| 5 |                                   |          |                |                                               |

**Result:** ___ of 5 within 60 s; median time ___ s. Target met if at least 4 of 5.

Main remarks to report in the Validation chapter (one or two lines):
