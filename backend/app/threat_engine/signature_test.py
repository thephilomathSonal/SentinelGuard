from pathlib import Path


def read_file_signature(file_path):
    try:
        with open(file_path, "rb") as file:
            return file.read(8)
    except (FileNotFoundError, PermissionError):
        return b""


test_file = Path("monitored_folder/history_test.exe")

print(read_file_signature(test_file)) 
