"""AccessGuard web page: press Scan to see the results in a table."""
import requests
from flask import Flask, render_template_string, request

from scanner import BASE_URL, USERS, login, own_note_ids

app = Flask(__name__)

PAGE = """
<!doctype html>
<title>AccessGuard</title>
<style>
  body { font-family: Arial, sans-serif; max-width: 700px; margin: 40px auto; }
  button { padding: 10px 24px; font-size: 16px; }
  table { border-collapse: collapse; width: 100%; margin-top: 20px; }
  th, td { border: 1px solid #ccc; padding: 8px; text-align: left; }
  .bad { color: #b00020; font-weight: bold; }
  .good { color: #1b7f3b; }
</style>
<h1>AccessGuard</h1>
<p>Target: {{ target }}</p>
<form method="post"><button>Scan</button></form>
{% if error %}<p class="bad">{{ error }}</p>{% endif %}
{% if results %}
  <h3>{{ results | selectattr("vulnerable") | list | length }} problem(s) found</h3>
  <table>
    <tr><th>Logged in as</th><th>Tried to open</th><th>Owner</th><th>Result</th></tr>
    {% for r in results %}
    <tr>
      <td>{{ r.attacker }}</td><td>{{ r.path }}</td><td>{{ r.victim }}</td>
      <td class="{{ 'bad' if r.vulnerable else 'good' }}">
        {{ 'VULNERABLE' if r.vulnerable else 'Blocked' }}
      </td>
    </tr>
    {% endfor %}
  </table>
{% endif %}
"""


def run_scan():
    sessions = {name: login(name, password) for name, password in USERS.items()}
    owned = {name: own_note_ids(session) for name, session in sessions.items()}
    results = []
    for attacker, session in sessions.items():
        for victim, note_ids in owned.items():
            if attacker == victim:
                continue
            for note_id in note_ids:
                path = f"/notes/{note_id}"
                response = session.get(BASE_URL + path, timeout=5)
                results.append({
                    "attacker": attacker,
                    "victim": victim,
                    "path": path,
                    "vulnerable": response.status_code == 200,
                })
    return results


@app.route("/", methods=["GET", "POST"])
def index():
    results, error = None, None
    if request.method == "POST":
        try:
            results = run_scan()
        except requests.RequestException:
            error = "Scan failed. Is demo_app.py running?"
    return render_template_string(PAGE, target=BASE_URL, results=results, error=error)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)
