"""AccessGuard: checks whether one user can open another user's notes.

Run it only against apps you own or have permission to test.
"""
import re

import requests

BASE_URL = "http://127.0.0.1:5000"
USERS = {"alice": "alice123", "bob": "bob123"}


def login(username, password):
    """Log in and return a session that remembers the login cookie."""
    session = requests.Session()
    response = session.post(
        BASE_URL + "/login",
        data={"username": username, "password": password},
        timeout=5,
    )
    response.raise_for_status()
    return session


def own_note_ids(session):
    """Read the home page to find which notes belong to this user."""
    page = session.get(BASE_URL + "/", timeout=5).text
    return re.findall(r'href="/notes/(\d+)"', page)


def scan():
    sessions = {name: login(name, password) for name, password in USERS.items()}
    owned = {name: own_note_ids(session) for name, session in sessions.items()}
    findings = 0

    for attacker, session in sessions.items():
        for victim, note_ids in owned.items():
            if attacker == victim:
                continue
            for note_id in note_ids:
                path = f"/notes/{note_id}"
                response = session.get(BASE_URL + path, timeout=5)
                if response.status_code == 200:
                    findings += 1
                    print(f"[VULNERABLE] {attacker} can open {victim}'s {path}")
                else:
                    print(f"[OK] {attacker} is blocked from {path} ({response.status_code})")

    print(f"\nScan finished: {findings} problem(s) found.")


if __name__ == "__main__":
    scan()
