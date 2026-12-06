#!/usr/bin/env bash
cd "$(dirname "$0")/backend"
echo "Installing backend dependencies..."
pip install -r requirements.txt
echo "Starting CYBERSENTINEL Full-Stack Server at http://127.0.0.1:8000 ..."
uvicorn main:app --reload --port 8000
