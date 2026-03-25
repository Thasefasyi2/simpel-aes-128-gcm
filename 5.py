import os
import base64
import psycopg2
import pandas as pd
import uuid
import zipfile
import shutil
from flask import Flask, render_template, request, redirect, url_for, flash, send_file, send_from_directory
from Crypto.Cipher import AES
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = "secret-key-demo"

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB
ALLOWED_EXTENSIONS = {"pdf"}

# =========================================================
# db
# =========================================================

DB_CONFIG = {
    "host": "localhost",
    "port": 5432,
    "dbname": "contoh2",
    "user": "postgres",
    "password": "11223344",
}

AES_KEY = b"1234567890abcdef"  # ini 16 byte


# =========================================================
# tabel
# =========================================================

def get_connection():
    return psycopg2.connect(**DB_CONFIG)


def create_table():
    sql = """
    CREATE TABLE IF NOT EXISTS biodata_rahasia (
        id SERIAL PRIMARY KEY,

        nama_nonce TEXT NOT NULL,
        nama_ciphertext TEXT NOT NULL,
        nama_tag TEXT NOT NULL,

        umur_nonce TEXT NOT NULL,
        umur_ciphertext TEXT NOT NULL,
        umur_tag TEXT NOT NULL,

        alamat_nonce TEXT NOT NULL,
        alamat_ciphertext TEXT NOT NULL,
        alamat_tag TEXT NOT NULL,

        pdf_filename TEXT
    );
    """
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
        conn.commit()


# =========================================================
# ENKRIPSI / DEKRIPSI
# =========================================================

def encrypt_aes_gcm(plaintext: str, key: bytes) -> dict:
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))

    return {
        "nonce": base64.b64encode(cipher.nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "tag": base64.b64encode(tag).decode("utf-8"),
    }


def decrypt_aes_gcm(nonce_b64: str, ciphertext_b64: str, tag_b64: str, key: bytes) -> str:
    nonce = base64.b64decode(nonce_b64)
    ciphertext = base64.b64decode(ciphertext_b64)
    tag = base64.b64decode(tag_b64)

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext.decode("utf-8")

# =========================================================
# FILE VALIDASI
# =========================================================

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

# =========================================================
# data
# =========================================================

def encrypt_biodata(nama, umur, alamat):
    return (
        encrypt_aes_gcm(str(nama), AES_KEY),
        encrypt_aes_gcm(str(umur), AES_KEY),
        encrypt_aes_gcm(str(alamat), AES_KEY),
    )


def decrypt_row(row):
    return {
        "id": row[0],
        "nama": decrypt_aes_gcm(row[1], row[2], row[3], AES_KEY),
        "umur": decrypt_aes_gcm(row[4], row[5], row[6], AES_KEY),
        "alamat": decrypt_aes_gcm(row[7], row[8], row[9], AES_KEY),
        "pdf": row[10]
    }


def get_all_biodata():
    sql = """
    SELECT
        id,
        nama_nonce, nama_ciphertext, nama_tag,
        umur_nonce, umur_ciphertext, umur_tag,
        alamat_nonce, alamat_ciphertext, alamat_tag,
        pdf_filename
    FROM biodata_rahasia
    ORDER BY id ASC;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            rows = cur.fetchall()

    return [decrypt_row(row) for row in rows]


def get_biodata_by_id(biodata_id):
    sql = """
    SELECT
        id,
        nama_nonce, nama_ciphertext, nama_tag,
        umur_nonce, umur_ciphertext, umur_tag,
        alamat_nonce, alamat_ciphertext, alamat_tag,
        pdf_filename
    FROM biodata_rahasia
    WHERE id = %s;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (biodata_id,))
            row = cur.fetchone()

    if not row:
        return None

    return decrypt_row(row)


# route html

@app.route("/")
def index():
    data = get_all_biodata()
    return render_template("index.html", data=data)


@app.route("/create", methods=["POST"])
def create_biodata():
    nama = request.form.get("nama", "").strip()
    umur = request.form.get("umur", "").strip()
    alamat = request.form.get("alamat", "").strip()

    if not nama or not umur or not alamat:
        flash("Semua field wajib diisi.")
        return redirect(url_for("index"))

    file = request.files.get("pdf")
    
    # WAJIB ADA FILE
    if not file or file.filename == "":
        flash("PDF wajib diupload")
        return redirect(url_for("index"))

    if not allowed_file(file.filename):
        flash("Hanya file PDF")
        return redirect(url_for("index"))

    content = file.read()
    if len(content) > MAX_FILE_SIZE:
        flash("Max 5MB")
        return redirect(url_for("index"))

    file.seek(0)

    filename = str(uuid.uuid4()) + ".pdf"
    file.save(os.path.join(UPLOAD_FOLDER, filename))

    enc_nama, enc_umur, enc_alamat = encrypt_biodata(nama, umur, alamat)

    sql = """
    INSERT INTO biodata_rahasia (
        nama_nonce, nama_ciphertext, nama_tag,
        umur_nonce, umur_ciphertext, umur_tag,
        alamat_nonce, alamat_ciphertext, alamat_tag,
        pdf_filename
    )
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (
                enc_nama["nonce"], enc_nama["ciphertext"], enc_nama["tag"],
                enc_umur["nonce"], enc_umur["ciphertext"], enc_umur["tag"],
                enc_alamat["nonce"], enc_alamat["ciphertext"], enc_alamat["tag"],
                filename
            ))
        conn.commit()

    flash("Data berhasil ditambahkan.")
    return redirect(url_for("index"))


@app.route("/edit/<int:biodata_id>")
def edit_page(biodata_id):
    item = get_biodata_by_id(biodata_id)
    if not item:
        flash("Data tidak ditemukan.")
        return redirect(url_for("index"))

    return render_template("edit.html", item=item)


@app.route("/update/<int:biodata_id>", methods=["POST"])
@app.route("/update/<int:biodata_id>", methods=["POST"])
def update_biodata(biodata_id):
    existing = get_biodata_by_id(biodata_id)
    if not existing:
        flash("Data tidak ditemukan.")
        return redirect(url_for("index"))

    nama = request.form.get("nama", "").strip()
    umur = request.form.get("umur", "").strip()
    alamat = request.form.get("alamat", "").strip()

    if not nama or not umur or not alamat:
        flash("Semua field wajib diisi.")
        return redirect(url_for("edit_page", biodata_id=biodata_id))

    file = request.files.get("pdf")
    filename = existing["pdf"]

    if file and file.filename:
        if not allowed_file(file.filename):
            flash("Hanya PDF")
            return redirect(url_for("edit_page", biodata_id=biodata_id))

        content = file.read()
        if len(content) > MAX_FILE_SIZE:
            flash("Max 5MB")
            return redirect(url_for("edit_page", biodata_id=biodata_id))

        file.seek(0)

        # hapus lama
        if existing["pdf"]:
            old_path = os.path.join(UPLOAD_FOLDER, existing["pdf"])
            if os.path.exists(old_path):
                os.remove(old_path)

        filename = str(uuid.uuid4()) + ".pdf"
        file.save(os.path.join(UPLOAD_FOLDER, filename))

    enc_nama, enc_umur, enc_alamat = encrypt_biodata(nama, umur, alamat)

    sql = """
    UPDATE biodata_rahasia
    SET
        nama_nonce = %s,
        nama_ciphertext = %s,
        nama_tag = %s,
        umur_nonce = %s,
        umur_ciphertext = %s,
        umur_tag = %s,
        alamat_nonce = %s,
        alamat_ciphertext = %s,
        alamat_tag = %s,
        pdf_filename = %s
    WHERE id = %s;
    """

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (
                enc_nama["nonce"], enc_nama["ciphertext"], enc_nama["tag"],
                enc_umur["nonce"], enc_umur["ciphertext"], enc_umur["tag"],
                enc_alamat["nonce"], enc_alamat["ciphertext"], enc_alamat["tag"],
                filename,
                biodata_id
            ))
        conn.commit()

    flash("Data berhasil diupdate.")
    return redirect(url_for("index"))


@app.route("/delete/<int:biodata_id>", methods=["POST"])
def delete_biodata(biodata_id):
    existing = get_biodata_by_id(biodata_id)

    # hapus file PDF
    if existing and existing["pdf"]:
        path = os.path.join(UPLOAD_FOLDER, existing["pdf"])
        if os.path.exists(path):
            os.remove(path)

    sql = "DELETE FROM biodata_rahasia WHERE id = %s;"

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (biodata_id,))
        conn.commit()

    flash("Data berhasil dihapus.")
    return redirect(url_for("index"))

@app.route('/uploads/<filename>')
def uploaded_file(filename):
    return send_from_directory(UPLOAD_FOLDER, filename)

# =========================================================
# EXPORT EXCEL
# =========================================================

import zipfile
import shutil

@app.route("/export")
def export():
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
            SELECT
                id,
                nama_nonce, nama_ciphertext, nama_tag,
                umur_nonce, umur_ciphertext, umur_tag,
                alamat_nonce, alamat_ciphertext, alamat_tag,
                pdf_filename
            FROM biodata_rahasia
            """)
            rows = cur.fetchall()

    data = [decrypt_row(r) for r in rows]

    # =========================
    # kebutuhan excel
    # =========================
    df = pd.DataFrame(data)
    def make_link(filename):
        if filename:
            return f'=HYPERLINK("pdf/{filename}", "Buka PDF")'
        return ""

    df["pdf_link"] = df["pdf"].apply(make_link)

    export_id = str(uuid.uuid4())
    export_folder = f"export_{export_id}"
    os.makedirs(export_folder, exist_ok=True)

    excel_path = os.path.join(export_folder, "data.xlsx")
    df.to_excel(excel_path, index=False)

    # =========================
    # copy PDF
    # =========================
    pdf_folder = os.path.join(export_folder, "pdf")
    os.makedirs(pdf_folder, exist_ok=True)

    for item in data:
        if item["pdf"]:
            src = os.path.join(UPLOAD_FOLDER, item["pdf"])
            dst = os.path.join(pdf_folder, item["pdf"])

            if os.path.exists(src):
                shutil.copy(src, dst)

    # =========================
    # nge zip 
    # =========================
    zip_path = f"{export_folder}.zip"

    with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
        for root, dirs, files in os.walk(export_folder):
            for file in files:
                full_path = os.path.join(root, file)
                arcname = os.path.relpath(full_path, export_folder)
                zipf.write(full_path, arcname)

    # =========================
    # send
    # =========================
    return send_file(zip_path, as_attachment=True)

# =========================================================
# mainan
# =========================================================

if __name__ == "__main__":
    create_table()
    app.run(host="0.0.0.0", port=5000, debug=True)