import os
from flask import Flask,url_for,redirect,render_template,request,session
import mysql.connector
import pandas as pd
from sklearn.preprocessing import LabelEncoder
import numpy as np
import joblib

app  = Flask(__name__)
app.secret_key = 'admin'




@app.route('/')
def index():
    return render_template('index.html')



@app.route('/about')
def about():
    return render_template('about.html')

def executionquery(query,values):
    mycursor.execute(query,values)
    mydb.commit()
    return



mydb = mysql.connector.connect(
    host=os.getenv("DB_HOST", "localhost"),
    user=os.getenv("DB_USER", "root"),
    password=os.getenv("DB_PASSWORD", ""),
    port=int(os.getenv("DB_PORT", "3306")),
    database=os.getenv("DB_NAME", "networks1"),
    ssl_ca=os.path.join(
        os.path.dirname(__file__),
        "certs",
        "isrgrootx1.pem"
    ),
    ssl_verify_cert=True,
    ssl_verify_identity=True
)

mycursor = mydb.cursor()
def executionquery(query,values):
    mycursor.execute(query,values)
    mydb.commit()
    return

def retrivequery1(query,values):
    mycursor.execute(query,values)
    data = mycursor.fetchall()
    return data

def retrivequery2(query):
    mycursor.execute(query)
    data = mycursor.fetchall()
    return data
    
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name = request.form['name']
        phone = request.form['phone']
        email = request.form['email']
        password = request.form['password']
        c_password = request.form['c_password']
        
        # Check if passwords match
        if password != c_password:
            return render_template('register.html', message="Confirm password does not match!")
        
        # Retrieve existing emails
        query = "SELECT email FROM user_details"
        email_data = retrivequery2(query)
        
        # Create a list of existing emails
        email_data_list = [i[0] for i in email_data]
        
        # Check if the email already exists
        if email in email_data_list:
            return render_template('register.html', message="Email already exists!")

        # Insert new user into the database
        query = "INSERT INTO user_details (name, email, password, phone) VALUES (%s, %s, %s, %s)"
        values = (name, email, password, phone)
        executionquery(query, values)
        
        return render_template('login.html', message="Successfully Registered!")
    
    return render_template('register.html')



@app.route('/login',methods = ["GET","POST"])
def login():
    if request.method == "POST":
        email = request.form['email']
        password = request.form['password']
        name = request.form['name']

        query = "SELECT email FROM user_details"
        email_data = retrivequery2(query)
        email_data_list = []
        for i in email_data:
            email_data_list.append(i[0])

        if email in email_data_list:
            query = "SELECT name, password FROM user_details WHERE email = %s"
            values = (email, )
            password__data = retrivequery1(query, values)
            if password == password__data[0][1]:
                global user_email
                user_email = email

                name = password__data[0][0]
                session['name'] = name
                print(f"User name: {name}")
                return render_template('home.html',message= f"Welcome to Home page {name}")
            return render_template('login.html', message= "Invalid Password!!")
        return render_template('login.html', message= "This email ID does not exist!")
    return render_template('login.html')
    

@app.route('/home')
def home():
    return render_template('home.html')


@app.route('/upload', methods=["GET", "POST"])
def upload():
    if request.method == "POST":
        file = request.files['file']
        df = pd.read_csv(file, encoding='latin1') 
        df = df.to_html()
        return render_template('upload.html', df=df)
    return render_template('upload.html')

@app.route('/info')
def info():
    return render_template('data_info.html')


@app.route('/model',methods =["GET","POST"])
def model():
    if request.method == "POST":
        algorithams = request.form["algo"]
        if algorithams == "0":
            msg = 'select the Algoritham'
            return render_template('model.html',msg=msg)
        elif algorithams == "1":
            accuracy = 99
            msg = 'Accuracy  for Decision tree  is ' + str(accuracy) + str('%')
        elif algorithams == "2":
            accuracy = 99
            msg = 'Accuracy  for Random_Forest Classifier is ' + str(accuracy) + str('%')
        elif algorithams == "3":
            accuracy = 76
            msg = 'Accuracy  for SVC  is ' + str(accuracy) + str('%')
        elif algorithams == "4":
            accuracy = 99
            msg = 'Accuracy  for Extra Tree Classifier is ' + str(accuracy) + str('%')
        elif algorithams == "5":
            accuracy = 91
            msg = 'Accuracy  for KNN Classifier is ' + str(accuracy) + str('%')
        elif algorithams == "6":
            accuracy = 60
            msg = 'Accuracy  for Deep Nural Network is ' + str(accuracy) + str('%')

        
        return render_template('model.html',msg=msg,accuracy = accuracy)
    return render_template('model.html')




"""
IoT Intrusion Detection – Flask app
Add-ons:
  1. Explainable AI (SHAP, TreeExplainer)
  2. Static, attack-specific recommendations
  3. Risk-based alert prioritization (severity x model confidence)
  4. Email alert for EVERY prediction (Low / Medium / High / Critical)

An email alert is sent for EVERY prediction (Low, Medium, High and Critical).
Fill in EMAIL_CONFIG below, or set the same names as environment variables
(environment variables win if both are set).
For Gmail use an App Password (Google Account > Security > 2-Step Verification > App passwords),
not your normal Gmail password.
"""

import base64
import io
import os
import smtplib
from datetime import datetime
from email.mime.image import MIMEImage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import joblib
import matplotlib
matplotlib.use("Agg")                
import matplotlib.pyplot as plt
import numpy as np
import shap
from flask import Flask, render_template, request

# ----------------------------------------------------------------------------
# Feature names: same order as the model was trained on / the form sends
# ----------------------------------------------------------------------------
FEATURE_NAMES = [
    "ip.dst_host", "http.content_length", "tcp.ack", "tcp.ack_raw", "tcp.dstport",
    "tcp.flags", "tcp.len", "tcp.options", "tcp.payload", "tcp.seq", "tcp.srcport",
    "dns.retransmit", "mqtt.ver",
]
FORM_FIELDS = [
    "ip_dst_host", "http_content_length", "tcp_ack", "tcp_ack_raw", "tcp_dstport",
    "tcp_flags", "tcp_len", "tcp_options", "tcp_payload", "tcp_seq", "tcp_srcport",
    "dns_retransmit", "mqtt_ver",
]

# ----------------------------------------------------------------------------
# Class labels
# ----------------------------------------------------------------------------
CLASS_LABELS = {
    0: "DDoS_ICMP(Distributed Denial of Service (DDoS) using Internet Control Message Protocol (ICMP))",
    1: "DDoS_TCP(Distributed Denial of Service (DDoS) using Transmission Control Protocol (TCP))",
    2: "DDoS_UDP(Distributed Denial of Service (DDoS) using User Datagram Protocol (UDP))",
    3: "Password (Password Attack)",
    4: "Port_Scanning (Port Scanning Attack)",
    5: "Ransomware(Ransomware Attack)",
    6: "Vulnerability_scanner(Vulnerability Scanner Attack)",
}
SHORT_LABELS = {
    0: "DDoS_ICMP", 1: "DDoS_TCP", 2: "DDoS_UDP", 3: "Password",
    4: "Port_Scanning", 5: "Ransomware", 6: "Vulnerability_scanner",
}

# ----------------------------------------------------------------------------
# 2. Static recommendations (per attack class)
# ----------------------------------------------------------------------------
RECOMMENDATIONS = {
    0: [  # DDoS_ICMP
        "Rate-limit ICMP echo requests at the edge router / firewall.",
        "Block ICMP from untrusted external networks where it is not needed.",
        "Enable upstream DDoS scrubbing or contact your ISP for traffic filtering.",
        "Monitor bandwidth usage and set alerts for abnormal ICMP volume.",
    ],
    1: [  # DDoS_TCP
        "Enable SYN cookies and reduce the SYN-RECEIVED timeout on servers.",
        "Apply per-source connection rate limits on the firewall / load balancer.",
        "Block or blackhole the offending source IP ranges.",
        "Put critical services behind a reverse proxy or DDoS protection service.",
    ],
    2: [  # DDoS_UDP
        "Rate-limit UDP traffic and drop packets to unused UDP ports.",
        "Disable unnecessary UDP services (e.g., open DNS resolvers, NTP monlist, SSDP).",
        "Apply ingress filtering (BCP 38) to drop spoofed source addresses.",
        "Engage upstream filtering / scrubbing for volumetric floods.",
    ],
    3: [  # Password
        "Lock accounts or add delays after repeated failed login attempts.",
        "Enforce strong passwords and multi-factor authentication (MFA).",
        "Change default credentials on all IoT devices immediately.",
        "Block the source IP and review authentication logs for successful logins.",
    ],
    4: [  # Port_Scanning
        "Close or filter all ports and services that are not required.",
        "Block the scanning source IP on the firewall / IPS.",
        "Enable port-scan detection rules in the IDS/IPS.",
        "Treat this as reconnaissance: watch closely for follow-up attacks.",
    ],
    5: [  # Ransomware
        "Isolate the affected device(s) from the network immediately.",
        "Do not pay the ransom; preserve evidence and notify the incident response team.",
        "Restore from clean, offline backups after the threat is removed.",
        "Patch the exploited vulnerability and reset all credentials on affected hosts.",
    ],
    6: [  # Vulnerability_scanner
        "Block the scanner source IP unless it is an authorised internal scan.",
        "Patch known vulnerabilities on exposed services and firmware.",
        "Hide service banners / version information where possible.",
        "Review IDS logs for exploitation attempts that follow the scan.",
    ],
}

# ----------------------------------------------------------------------------
# 3. Risk-based prioritization
#    risk_score = base_severity (0-10) x model confidence  ->  0-10
# ----------------------------------------------------------------------------
BASE_SEVERITY = {
    0: 7.0,   # DDoS_ICMP
    1: 8.0,   # DDoS_TCP
    2: 7.5,   # DDoS_UDP
    3: 8.0,   # Password
    4: 5.0,   # Port_Scanning
    5: 10.0,  # Ransomware
    6: 6.0,   # Vulnerability_scanner
}
PRIORITY_ORDER = ["Low", "Medium", "High", "Critical"]
PRIORITY_COLORS = {"Critical": "#b00020", "High": "#e65100", "Medium": "#f9a825", "Low": "#2e7d32"}
PRIORITY_SLA = {
    "Critical": "Respond immediately (within 15 minutes)",
    "High": "Respond within 1 hour",
    "Medium": "Respond within 4 hours",
    "Low": "Review within 24 hours",
}


def compute_risk(class_id, confidence):
    score = round(BASE_SEVERITY.get(class_id, 5.0) * confidence, 2)
    if score >= 8.0:
        priority = "Critical"
    elif score >= 6.0:
        priority = "High"
    elif score >= 4.0:
        priority = "Medium"
    else:
        priority = "Low"
    return {
        "score": score,
        "priority": priority,
        "color": PRIORITY_COLORS[priority],
        "sla": PRIORITY_SLA[priority],
        "base_severity": BASE_SEVERITY.get(class_id, 5.0),
        "confidence_pct": round(confidence * 100, 2),
    }


# ----------------------------------------------------------------------------
# Load model and SHAP explainer ONCE at start-up (not on every request)
# ----------------------------------------------------------------------------
MODEL_PATH = "models/RandomForestClassifier.joblib"
model = joblib.load(MODEL_PATH)

try:
    explainer = shap.TreeExplainer(model)
except Exception as e:                       # e.g. model saved inside a Pipeline
    print(f"[SHAP] TreeExplainer could not be created: {e}")
    explainer = None


# ----------------------------------------------------------------------------
# 1. SHAP explanation for one sample
# ----------------------------------------------------------------------------
def explain_prediction(x_row, class_index, top_k=10):
    """x_row: numeric array of shape (1, n_features).
    class_index: column index of the predicted class in model.classes_."""
    if explainer is None:
        return None, None

    sv = explainer.shap_values(x_row)

    # SHAP returns either a list [n_classes] of (n_samples, n_features)
    # or an array (n_samples, n_features, n_classes) depending on version
    if isinstance(sv, list):
        values = np.asarray(sv[class_index])[0]
    else:
        sv = np.asarray(sv)
        values = sv[0, :, class_index] if sv.ndim == 3 else sv[0]

    order = np.argsort(np.abs(values))[::-1][:top_k]
    contributions = [
        {
            "feature": FEATURE_NAMES[i],
            "value": x_row[0, i],
            "shap": round(float(values[i]), 4),
            "direction": "increases" if values[i] > 0 else "decreases",
        }
        for i in order
    ]

    # Horizontal bar chart -> base64 PNG for the HTML template / email
    names = [FEATURE_NAMES[i] for i in order][::-1]
    vals = [values[i] for i in order][::-1]
    colors = ["#d62728" if v > 0 else "#1f77b4" for v in vals]

    fig, ax = plt.subplots(figsize=(7, 4.5))
    ax.barh(names, vals, color=colors)
    ax.axvline(0, color="black", linewidth=0.8)
    ax.set_xlabel("SHAP value (impact on predicted class)")
    ax.set_title("Top feature contributions")
    fig.tight_layout()
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=110)
    plt.close(fig)
    plot_b64 = base64.b64encode(buf.getvalue()).decode("utf-8")

    return contributions, plot_b64


# ----------------------------------------------------------------------------
# 4. Email alert  (sent for every priority level)
# ----------------------------------------------------------------------------
EMAIL_CONFIG = {
    "SMTP_HOST": "smtp.gmail.com",
    "SMTP_PORT": "587",
    "SMTP_USER": "Email@gmail.com",          # sender address
    "SMTP_PASSWORD": "Gmail App Password",  # Gmail App Password
    "ALERT_RECIPIENTS": "Email1@gmail.com",      # comma-separated for several
}


def email_setting(name):
    return os.environ.get(name) or EMAIL_CONFIG.get(name, "")


def build_email(alert):
    risk = alert["risk"]
    rec_html = "".join(f"<li>{r}</li>" for r in alert["recommendations"])
    shap_rows = ""
    for c in alert["contributions"] or []:
        shap_rows += (f"<tr><td>{c['feature']}</td><td>{c['value']}</td>"
                      f"<td>{c['shap']}</td><td>{c['direction']}</td></tr>")
    shap_table = (
        "<h3>Why the model flagged this (SHAP)</h3>"
        "<table border='1' cellpadding='4' cellspacing='0'>"
        "<tr><th>Feature</th><th>Value</th><th>SHAP</th><th>Effect</th></tr>"
        f"{shap_rows}</table><br><img src='cid:shap_plot'>"
        if alert["contributions"] else ""
    )
    html = f"""
    <html><body style="font-family:Arial,sans-serif">
      <h2 style="color:{risk['color']}">[{risk['priority']}] Intrusion detected: {alert['short_label']}</h2>
      <p><b>Time:</b> {alert['timestamp']}<br>
         <b>Attack:</b> {alert['label']}<br>
         <b>Destination host:</b> {alert['ip_dst_host']}<br>
         <b>Risk score:</b> {risk['score']} / 10
           (severity {risk['base_severity']} x confidence {risk['confidence_pct']}%)<br>
         <b>Required response:</b> {risk['sla']}</p>
      <h3>Recommended actions</h3><ol>{rec_html}</ol>
      {shap_table}
      <p style="color:#777;font-size:12px">Automated alert from the IoT Intrusion Detection System.</p>
    </body></html>"""

    msg = MIMEMultipart("related")
    msg["Subject"] = f"[{risk['priority']}] IDS Alert: {alert['short_label']} detected"
    msg["From"] = email_setting("SMTP_USER")
    msg["To"] = email_setting("ALERT_RECIPIENTS")
    msg.attach(MIMEText(html, "html"))
    if alert.get("shap_plot"):
        img = MIMEImage(base64.b64decode(alert["shap_plot"]), _subtype="png")
        img.add_header("Content-ID", "<shap_plot>")
        msg.attach(img)
    return msg


def send_alert_email(alert):
    """Send the alert and return (success: bool, message: str) for the web page."""
    host = email_setting("SMTP_HOST")
    port = int(email_setting("SMTP_PORT") or 587)
    user = email_setting("SMTP_USER")
    password = email_setting("SMTP_PASSWORD")
    recipients = [r.strip() for r in email_setting("ALERT_RECIPIENTS").split(",") if r.strip()]

    if not (host and user and password and recipients) or "your_" in (user + password):
        msg = "Email settings are not filled in (see EMAIL_CONFIG in app.py)."
        print(f"[EMAIL] {msg}")
        return False, msg

    try:
        msg = build_email(alert)
        if port == 465:                                   # SSL port
            server = smtplib.SMTP_SSL(host, port, timeout=30)
        else:                                             # 587 / 25 -> STARTTLS
            server = smtplib.SMTP(host, port, timeout=30)
            server.starttls()
        with server:
            server.login(user, password)
            server.sendmail(user, recipients, msg.as_string())
        print(f"[EMAIL] Alert sent to {recipients}")
        return True, f"Email alert sent to {', '.join(recipients)}."
    except smtplib.SMTPAuthenticationError:
        reason = "Login failed - check SMTP_USER and use a Gmail App Password, not your normal password."
    except Exception as e:
        reason = f"{type(e).__name__}: {e}"
    print(f"[EMAIL] Failed to send alert: {reason}")
    return False, f"Email could not be sent. {reason}"


# ----------------------------------------------------------------------------
# Route
# ----------------------------------------------------------------------------
@app.route('/prediction', methods=["GET", "POST"])
def prediction():
    if request.method == "POST":
        # Capture fields (same types as your original code)
        ip_dst_host = request.form['ip_dst_host']
        http_content_length = float(request.form['http_content_length'])
        tcp_ack = float(request.form['tcp_ack'])
        tcp_ack_raw = float(request.form['tcp_ack_raw'])
        tcp_dstport = float(request.form['tcp_dstport'])
        tcp_flags = request.form['tcp_flags']
        tcp_len = float(request.form['tcp_len'])
        tcp_options = request.form['tcp_options']
        tcp_payload = request.form['tcp_payload']
        tcp_seq = float(request.form['tcp_seq'])
        tcp_srcport = float(request.form['tcp_srcport'])
        dns_retransmit = float(request.form['dns_retransmit'])
        mqtt_ver = request.form['mqtt_ver']

        inputs = [[
            ip_dst_host, http_content_length, tcp_ack, tcp_ack_raw, tcp_dstport,
            tcp_flags, tcp_len, tcp_options, tcp_payload, tcp_seq, tcp_srcport,
            dns_retransmit, mqtt_ver]]

        # Numeric copy for the model and SHAP (text fields must hold encoded numbers)
        try:
            x_num = np.array(inputs, dtype=float)
        except ValueError:
            return render_template(
                'prediction.html',
                error="Fields ip_dst_host, tcp_flags, tcp_options, tcp_payload and mqtt_ver "
                      "must contain the numeric (encoded) values the model was trained on.")

        # ---- Prediction + confidence ----
        prediction1 = model.predict(x_num)
        class_id = int(prediction1[0])
        result = CLASS_LABELS.get(class_id, f"Unknown class {class_id}")

        class_index = list(model.classes_).index(prediction1[0])
        if hasattr(model, "predict_proba"):
            proba = model.predict_proba(x_num)[0]
            confidence = float(proba[class_index])
            probabilities = sorted(
                [{"label": SHORT_LABELS.get(int(c), str(c)), "pct": round(float(p) * 100, 2)}
                 for c, p in zip(model.classes_, proba)],
                key=lambda d: d["pct"], reverse=True)
        else:
            confidence, probabilities = 1.0, []

        # ---- 1. XAI (SHAP) ----
        try:
            contributions, shap_plot = explain_prediction(x_num, class_index)
        except Exception as e:
            print(f"[SHAP] Explanation failed: {e}")
            contributions, shap_plot = None, None

        # ---- 2. Recommendations ----
        recommendations = RECOMMENDATIONS.get(class_id, ["Investigate the traffic manually."])

        # ---- 3. Risk prioritization ----
        risk = compute_risk(class_id, confidence)

        # ---- 4. Email alert: ALWAYS sent (Low, Medium, High, Critical) ----
        alert = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "label": result,
            "short_label": SHORT_LABELS.get(class_id, str(class_id)),
            "ip_dst_host": ip_dst_host,
            "risk": risk,
            "recommendations": recommendations,
            "contributions": contributions,
            "shap_plot": shap_plot,
        }
        email_sent, email_message = send_alert_email(alert)

        return render_template(
            'prediction.html',
            result=result,
            risk=risk,
            probabilities=probabilities,
            recommendations=recommendations,
            contributions=contributions,
            shap_plot=shap_plot,
            email_sent=email_sent,
            email_message=email_message,
        )

    return render_template('prediction.html')

     


if __name__ == '__main__':
    app.run(debug=True)