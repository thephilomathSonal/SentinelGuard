import os
import shutil

QUARANTINE_FOLDER = "quarantine"


def quarantine_file(file_path):

    # Check whether the file still exists
    if not os.path.exists(file_path):
        print("⚠️ File no longer exists. Skipping quarantine.")
        return

    # Create quarantine folder if it doesn't exist
    os.makedirs(QUARANTINE_FOLDER, exist_ok=True)

    filename = os.path.basename(file_path)

    destination = os.path.join(QUARANTINE_FOLDER, filename)

    try:
      shutil.move(file_path, destination)
    except FileNotFoundError:
      print("⚠️ File disappeared before quarantine. Skipping.")
    return 

    print("\n🛡️ FILE QUARANTINED SUCCESSFULLY")
    print(f"📂 New Location : {destination}") 
