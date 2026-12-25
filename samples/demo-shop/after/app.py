"""Made up shop for the sample checkup report. The mistakes are planted on purpose. Never run this for real."""
import os
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)
PAYMENT_API_KEY = os.environ.get("PAYMENT_API_KEY", "")


@app.route("/orders")
def orders():
    db = sqlite3.connect("shop.db")
    customer = request.args.get("customer", "")
    rows = db.execute("SELECT * FROM orders WHERE customer = ?", (customer,)).fetchall()
    return {"orders": rows}


@app.route("/invoice")
def invoice():
    number = request.args.get("number", "0")
    subprocess.run(["make-invoice", "--", str(int(number))], check=False)
    return {"ok": True}


@app.route("/discount")
def discount():
    return {"price": eval(request.args.get("formula", "0"))}


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
