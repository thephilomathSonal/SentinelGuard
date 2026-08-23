import json
from pathlib import Path
from datetime import datetime


# =========================================================
# TRUSTED FILE STORAGE
# =========================================================

PROJECT_ROOT = Path(__file__).resolve().parents[3]

TRUSTED_FILE = (
    PROJECT_ROOT
    / "logs"
    / "trusted_files.json"
)


# =========================================================
# LOAD
# =========================================================

def _load_trusted_files():

    if not TRUSTED_FILE.exists():
        return []

    try:

        with open(
            TRUSTED_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            data = json.load(file)

            if isinstance(data, list):
                return data

            return []

    except (
        json.JSONDecodeError,
        FileNotFoundError
    ):

        return []


# =========================================================
# SAVE
# =========================================================

def _save_trusted_files(records):

    TRUSTED_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        TRUSTED_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            records,
            file,
            indent=4
        )


# =========================================================
# CHECK TRUST
# =========================================================

def is_trusted_hash(sha256):

    sha256 = str(
        sha256
    ).strip().lower()

    records = _load_trusted_files()

    return any(
        record.get("sha256") == sha256
        for record in records
    )


# =========================================================
# ADD TRUSTED HASH
# =========================================================

def add_trusted_hash(
    sha256,
    file_name=""
):

    sha256 = str(
        sha256
    ).strip().lower()

    records = _load_trusted_files()

    # Prevent duplicates
    if any(
        record.get("sha256") == sha256
        for record in records
    ):
        return False

    records.append({
        "sha256": sha256,
        "file": file_name,
        "trusted_at": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    })

    _save_trusted_files(records)

    return True


# =========================================================
# GET TRUSTED FILES
# =========================================================

def get_trusted_files():

    return _load_trusted_files() 
