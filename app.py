from flask import Flask, render_template, request, redirect, url_for, session, jsonify
import sqlite3
import hashlib
import random
import os
import cv2
import numpy as np
import base64
from datetime import datetime

app = Flask(__name__)
app.secret_key = "mfa_secret_key_2024"

# Folders
UPLOAD_FOLDER = "known_faces"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Database
def init_db():
    conn = sqlite3.connect("users.db")
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE,
        password TEXT,
        face_image TEXT
    )''')
    conn.commit()
    conn.close()

init_db()

# Send OTP (prints in terminal)
def send_otp(email, otp):
    print("\n" + "="*50)
    print(f"📧 OTP for {email}")
    print(f"🔐 Your One-Time Password is: {otp}")
    print("="*50 + "\n")
    return True

# Save base64 image
def save_face_image(email, image_data):
    filename = f"{email.replace('@', '_')}.jpg"
    filepath = os.path.join(UPLOAD_FOLDER, filename)
    
    # Remove header from base64 (data:image/jpeg;base64,)
    if ',' in image_data:
        image_data = image_data.split(',')[1]
    
    # Decode and save
    with open(filepath, "wb") as f:
        f.write(base64.b64decode(image_data))
    return filepath

# Detect face in image
def detect_face(image_data):
    # Convert base64 to image
    if ',' in image_data:
        image_data = image_data.split(',')[1]
    
    nparr = np.frombuffer(base64.b64decode(image_data), np.uint8)
    img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
    
    face_cascade = cv2.CascadeClassifier(cv2.data.haarcascades + 'haarcascade_frontalface_default.xml')
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    faces = face_cascade.detectMultiScale(gray, 1.3, 5)
    
    return len(faces) > 0, img if len(faces) > 0 else None

# Compare face with stored image
def verify_face(captured_image, stored_email):
    # Decode captured image
    if ',' in captured_image:
        captured_image = captured_image.split(',')[1]
    nparr = np.frombuffer(base64.b64decode(captured_image), np.uint8)
    captured_img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
    
    # Load stored image
    stored_path = os.path.join(UPLOAD_FOLDER, f"{stored_email.replace('@', '_')}.jpg")
    if not os.path.exists(stored_path):
        return False
    
    stored_img = cv2.imread(stored_path)
    
    # Detect faces in both images
    face_cascade = cv2.CascadeClassifier(cv2.data.haarcascades + 'haarcascade_frontalface_default.xml')
    
    gray_captured = cv2.cvtColor(captured_img, cv2.COLOR_BGR2GRAY)
    gray_stored = cv2.cvtColor(stored_img, cv2.COLOR_BGR2GRAY)
    
    faces_captured = face_cascade.detectMultiScale(gray_captured, 1.3, 5)
    faces_stored = face_cascade.detectMultiScale(gray_stored, 1.3, 5)
    
    # Simple verification: check if at least one face is detected in both
    return len(faces_captured) > 0 and len(faces_stored) > 0

# Routes
@app.route("/")
def index():
    return redirect(url_for("signup"))

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        email = request.form["email"]
        password = hashlib.sha256(request.form["password"].encode()).hexdigest()
        face_image = request.form.get("face_image")
        
        if not face_image:
            return render_template("signup.html", error="Please capture your face first!")
        
        # Detect face in captured image
        has_face, _ = detect_face(face_image)
        if not has_face:
            return render_template("signup.html", error="No face detected! Please try again.")
        
        # Save face image
        save_face_image(email, face_image)
        
        conn = sqlite3.connect("users.db")
        c = conn.cursor()
        try:
            c.execute("INSERT INTO users (email, password, face_image) VALUES (?, ?, ?)", 
                      (email, password, "saved"))
            conn.commit()
            return redirect(url_for("signin"))
        except sqlite3.IntegrityError:
            return render_template("signup.html", error="Email already exists!")
        finally:
            conn.close()
    
    return render_template("signup.html")

@app.route("/signin", methods=["GET", "POST"])
def signin():
    if request.method == "POST":
        email = request.form["email"]
        password = hashlib.sha256(request.form["password"].encode()).hexdigest()
        
        conn = sqlite3.connect("users.db")
        c = conn.cursor()
        c.execute("SELECT password FROM users WHERE email = ?", (email,))
        row = c.fetchone()
        conn.close()
        
        if row and row[0] == password:
            session["email"] = email
            otp = str(random.randint(100000, 999999))
            session["otp"] = otp
            send_otp(email, otp)
            return redirect(url_for("verify_otp"))
        else:
            return render_template("signin.html", error="Invalid email or password!")
    
    return render_template("signin.html")

@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    if request.method == "POST":
        user_otp = request.form["otp"]
        if user_otp == session.get("otp"):
            return redirect(url_for("face_auth"))
        else:
            return render_template("otp.html", error="Invalid OTP! Please try again.")
    
    return render_template("otp.html")

@app.route("/face-auth", methods=["GET", "POST"])
def face_auth():
    if request.method == "POST":
        face_image = request.form.get("face_image")
        
        if not face_image:
            return jsonify({"success": False, "error": "Please capture your face first!"})
        
        # Detect face in captured image
        has_face, _ = detect_face(face_image)
        if not has_face:
            return jsonify({"success": False, "error": "No face detected! Please try again."})
        
        # Verify face with stored image
        email = session.get("email")
        if verify_face(face_image, email):
            return jsonify({"success": True})
        else:
            return jsonify({"success": False, "error": "Face does not match! Please try again."})
    
    return render_template("face_auth.html")

@app.route("/auth-success")
def auth_success():
    email = session.get("email")
    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Login Success</title>
        <link rel="stylesheet" href="{url_for('static', filename='style.css')}">
    </head>
    <body>
        <div class="container">
            <div class="header" style="background: linear-gradient(135deg, #11998e 0%, #38ef7d 100%);">
                <h1>✅ Login Successful!</h1>
                <p>Multi-Factor Authentication Complete</p>
            </div>
            <div class="form-container" style="text-align: center;">
                <h2>Welcome {email}!</h2>
                <p style="margin: 20px 0;">You have successfully passed all security layers:</p>
                <ul style="text-align: left; display: inline-block;">
                    <li>✓ Password Verification</li>
                    <li>✓ OTP Verification</li>
                    <li>✓ Face Authentication</li>
                </ul>
                <br><br>
                <a href="/signin" class="btn" style="display: inline-block; text-decoration: none;">Logout</a>
            </div>
        </div>
    </body>
    </html>
    """

if __name__ == "__main__":
    print("\n" + "🌟"*20)
    print("🚀 MFA SYSTEM STARTING...")
    print("📱 Open in browser: http://127.0.0.1:5000")
    print("🌟"*20 + "\n")
    app.run(debug=True)