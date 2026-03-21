from flask import Flask, request, jsonify, render_template
from scraper import get_all_suspicious_urls
import os

app = Flask(__name__)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/scrape", methods=["POST"])
def api_scrape():
    data = request.json or {}
    manual_url = data.get("url")
    if manual_url and not manual_url.strip():
        manual_url = None

    # Calling get_all_suspicious_urls with enrich=False skips the threat scoring.
    # It simply returns the list of all suspicious URLs found in Reddit & Telegram.
    results = get_all_suspicious_urls(manual_url=manual_url, enrich=False)
    
    # We return the list directly for the frontend to render the huge table
    links = results.get("suspicious_urls", [])
    
    return jsonify({"links": links})

if __name__ == "__main__":
    os.makedirs("templates", exist_ok=True)
    os.makedirs("static", exist_ok=True)
    app.run(debug=True, port=5000)
