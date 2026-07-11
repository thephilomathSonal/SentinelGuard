from fastapi import FastAPI

app = FastAPI(
    title="SentinelGuard API",
    description="Open-Source Endpoint Detection Platform focused on intelligent file behavior monitoring and security education.",
    version="1.0.0"
)


@app.get("/")
def root():
    return {
        "project": "SentinelGuard",
        "status": "Running",
        "version": "1.0.0",
        "message": "Welcome to SentinelGuard API"
    }
