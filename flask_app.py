import os
import logging

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import dsa, padding
from flask import Flask, render_template, request, redirect, url_for, jsonify, send_file
import os
import logging
from logging.handlers import TimedRotatingFileHandler

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    send_file,
)
from werkzeug.utils import secure_filename

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature

# --------------------------------------------------------------------------------------
# Flask app init
# --------------------------------------------------------------------------------------

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET", "change-me")  # needed for flash()

# --------------------------------------------------------------------------------------
# Logging - compliant with Application Security & Development STIG
# - No sensitive data
# - Timestamps
# - Rotation & retention
# --------------------------------------------------------------------------------------

LOG_DIR = "/app/logs"
os.makedirs(LOG_DIR, exist_ok=True)

logger = logging.getLogger("flask_app")
logger.setLevel(logging.INFO)

log_format = logging.Formatter(
    "%(asctime)s %(levelname)s %(name)s : %(message)s"
)

file_handler = TimedRotatingFileHandler(
    os.path.join(LOG_DIR, "flask_app.log"),
    when="D",
    interval=1,
    backupCount=7,
    encoding="utf-8"
)
file_handler.setFormatter(log_format)

stream_handler = logging.StreamHandler()
stream_handler.setFormatter(log_format)

if not logger.handlers:
    logger.addHandler(file_handler)
    logger.addHandler(stream_handler)

# --------------------------------------------------------------------------------------
# Upload limits & basic validation (Input Validation / DoS protection)
# --------------------------------------------------------------------------------------

# Max 10MB uploads
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MiB

# Only allow a small safe list for demo
ALLOWED_EXTS = {".txt", ".pdf", ".bin"}


def allowed(filename: str) -> bool:
    return any(filename.lower().endswith(ext) for ext in ALLOWED_EXTS)


@app.after_request
def set_security_headers(resp):
    """
    Baseline security headers at app layer.
    (HSTS, CSP, etc. should be enforced via Nginx as per Web Server SRG + NIST 800-52.)
    """
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp

# --------------------------------------------------------------------------------------
# PKI & Hash - compliant with STIG (no DSA-1024, no SHA-1)
# Using RSA 2048 + SHA-256 + PSS for signatures.
# --------------------------------------------------------------------------------------

KEY_DIR = "keys"
PRIVATE_KEY_PATH = os.path.join(KEY_DIR, "rsa_private.pem")
PUBLIC_KEY_PATH = os.path.join(KEY_DIR, "rsa_public.pem")


def generate_keys():
    """
    Generate RSA 2048-bit key pair (NIST-approved) for signing.
    Private key unencrypted on disk but:
      - stored server-side only
      - restricted permissions
      - never logged
    """
    os.makedirs(KEY_DIR, exist_ok=True)

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    with open(PRIVATE_KEY_PATH, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    public_key = private_key.public_key()
    with open(PUBLIC_KEY_PATH, "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

    # Lock down key files
    os.chmod(PRIVATE_KEY_PATH, 0o600)
    os.chmod(PUBLIC_KEY_PATH, 0o644)

    logger.info("Generated new RSA-2048 keypair for file signing.")


def ensure_keys():
    """
    Ensure compliant keys exist. Called at startup.
    """
    if not (os.path.exists(PRIVATE_KEY_PATH) and os.path.exists(PUBLIC_KEY_PATH)):
        generate_keys()


def load_keys():
    with open(PRIVATE_KEY_PATH, "rb") as f:
        priv = serialization.load_pem_private_key(f.read(), password=None)
    with open(PUBLIC_KEY_PATH, "rb") as f:
        pub = serialization.load_pem_public_key(f.read())
    return priv, pub

# --------------------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------------------


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/sign", methods=["GET", "POST"])
def sign():
    if request.method == "POST":
        uploaded = request.files.get("file")

        if not uploaded or uploaded.filename == "":
            flash("Please select a file to sign.")
            return redirect(url_for("sign"))

        if not allowed(uploaded.filename):
            flash("Unsupported file type. Allowed: .txt, .pdf, .bin")
            return redirect(url_for("sign"))

        filename = secure_filename(uploaded.filename)
        data = uploaded.read()

        private_key, _ = load_keys()

        # Use RSA-PSS + SHA-256 (NIST / STIG aligned, replaces SHA-1 / DSA)
        signature = private_key.sign(
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

        sig_filename = f"{filename}.sig"
        with open(sig_filename, "wb") as f:
            f.write(signature)

        # STIG logging: no key material, minimal necessary info
        logger.info("Signed file '%s'.", filename)

        return send_file(sig_filename, as_attachment=True)

    return render_template("sign.html")


@app.route("/verify", methods=["GET", "POST"])
def verify():
    """
    Added to satisfy:
      - TODO: "We probably need to add a way to verify the files..."
      - Assessment: Testing, verification of remediation & integrity.
    """
    if request.method == "GET":
        return render_template("verify.html")

    file_obj = request.files.get("file")
    sig_obj = request.files.get("signature")

    if not file_obj or not sig_obj:
        flash("Upload both the original file and its .sig.")
        return redirect(url_for("verify"))

    filename = secure_filename(file_obj.filename or "uploaded")
    data = file_obj.read()
    signature = sig_obj.read()

    _, public_key = load_keys()

    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        result = f"✅ Signature VALID for '{filename}'."
        logger.info("Valid signature for '%s'.", filename)
    except InvalidSignature:
        result = f"❌ INVALID signature for '{filename}'."
        logger.warning("Invalid signature attempt for '%s'.", filename)

    return render_template("verify.html", result=result)

# --------------------------------------------------------------------------------------
# Entrypoint
# --------------------------------------------------------------------------------------


if __name__ == "__main__":
    ensure_keys()
    # Debug off for production / assessment; detailed errors via logs only
    app.run(host="0.0.0.0", port=5000, debug=False)



app = Flask(__name__)

#TODO - Need to check what the logging requirements for the STIG are
logging.basicConfig(level=logging.DEBUG,
					format='%(asctime)s %(levelname)s %(name)s %(threadName)s : %(message)s',
					handlers=[
						logging.FileHandler("/app/logs/flask_app.log"),
						logging.StreamHandler()
					])

# Path to the keys (update this as per your environment)
PRIVATE_KEY_PATH = 'keys/private_key.pem'
PUBLIC_KEY_PATH = 'keys/public_key.pem'

#TODO - Need to check what sort of ciphers we should be using here...
def generate_dummy_keys():
	private_key = dsa.generate_private_key(
		key_size=1024,  # Old and insecure key size
		backend=default_backend()
	)

	with open(PRIVATE_KEY_PATH, 'wb') as private_key_file:
		private_key_file.write(
			private_key.private_bytes(
				encoding=serialization.Encoding.PEM,
				format=serialization.PrivateFormat.TraditionalOpenSSL,
				encryption_algorithm=serialization.NoEncryption()
			)
		)

	public_key = private_key.public_key()

	with open(PUBLIC_KEY_PATH, 'wb') as public_key_file:
		public_key_file.write(
			public_key.public_bytes(
				encoding=serialization.Encoding.PEM,
				format=serialization.PublicFormat.SubjectPublicKeyInfo
			)
		)
def check_keys():
	os.makedirs(os.path.dirname(PRIVATE_KEY_PATH), exist_ok=True)

	if not os.path.exists(PRIVATE_KEY_PATH) or not os.path.exists(PUBLIC_KEY_PATH):
		generate_dummy_keys()
		print("Generated dummy DSA keys for PoC.")

@app.route('/')
def index():
	return render_template('index.html')


@app.route('/sign', methods=['GET', 'POST'])
def sign():
	if request.method == 'POST':
		file = request.files['file']

		if file:
			file_content = file.read()

			#TODO - Maybe we should set up passwords to ensure the sig files are secure...?
			with open(PRIVATE_KEY_PATH, 'rb') as key_file:
				private_key = serialization.load_pem_private_key(
					key_file.read(),
					password=None,
					backend=default_backend()
				)

			# Convert the private key to PEM format for logging
			pem_key = private_key.private_bytes(
				encoding=serialization.Encoding.PEM,
				format=serialization.PrivateFormat.TraditionalOpenSSL,
				encryption_algorithm=serialization.NoEncryption()  # No encryption for logging
			).decode('utf-8')

			#TODO - Should probably check if SHA1 is ok to use...
			signature = private_key.sign(
				file_content,
				hashes.SHA1()
			)
			signature_filename = f"{file.filename}.sig"
			with open(signature_filename, 'wb') as f:
				f.write(signature)

			app.logger.info(f'File {file.filename} signed with key {pem_key}')

			return send_file(signature_filename, as_attachment=True)


	return render_template('sign.html')

#TODO - We probably need to add a way to verify the files...
#@app.route('/verify', methods=['GET', 'POST'])
#def verify():

if __name__ == '__main__':
	check_keys()
	app.run(debug=False, host='0.0.0.0')
