from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.incidents import router as incidents_router 
from app.api.health import router as health_router  
from app.api.statistics import router as statistics_router
from app.api.history import router as history_router  
from app.intelligence.router import router as intelligence_router


app = FastAPI(
    title="SentinelGuard API",
    description="Open-Source Endpoint Detection Platform focused on intelligent file behavior monitoring and security education.",
    version="1.0.0"
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
    "http://127.0.0.1:5500",
    "http://127.0.0.1:5501",
    "https://sentinelguard-v4ls.onrender.com"
],
    
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
) 
app.include_router(health_router) 
app.include_router(statistics_router) 

@app.get("/")
def root():
    return {
        "project": "SentinelGuard",
        "status": "Running",
        "version": "1.0.0",
        "message": "Welcome to SentinelGuard API"
    } 
app.include_router(history_router) 
app.include_router(intelligence_router) 
app.include_router(incidents_router) 