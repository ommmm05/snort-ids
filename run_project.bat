@echo off
cd backend
start cmd /k python app.py
timeout /t 3
cd ..
start cmd /k python attack_simulation.py
start http://127.0.0.1:5000