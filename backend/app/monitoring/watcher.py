from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from pathlib import Path
import time
import os
class SentinelHandler(FileSystemEventHandler):

    def on_created(self, event):
        if not event.is_directory:
           

            file_name = os.path.basename(event.src_path)
            extension = os.path.splitext(file_name)[1]
            size = os.path.getsize(event.src_path)

        print("\n==============================")
        print("🟢 FILE CREATED")
        print("==============================")
        print(f"📄 Name      : {file_name}")
        print(f"📂 Extension : {extension}")
        print(f"📏 Size      : {size} Bytes")
        print(f"📍 Path      : {event.src_path}") 

observer = Observer()

handler = SentinelHandler()
project_root = Path(__file__).resolve().parents[3]
monitor_path = project_root / "monitored_folder"
observer.schedule(
    handler,
    path=monitor_path,
    recursive=True
)            
observer.start()

print("🛡️ SentinelGuard Monitoring Started...")
try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    observer.stop()

observer.join()
