@echo off
cd /d "%~dp0backend"
echo Installing backend dependencies...
pip install -r requirements.txt
echo Starting CYBERSENTINEL Full-Stack Server at http://127.0.0.1:8000 ...
start "" "http://127.0.0.1:8000"
uvicorn main:app --reload --port 8000
