@echo off
REM SIEM Pilot - Windows Setup Script

echo ================================================
echo SIEM Pilot - Automated Setup
echo ================================================
echo.

REM Check if Docker is installed
docker --version >nul 2>&1
if errorlevel 1 (
    echo Error: Docker is not installed. Please install Docker Desktop first.
    pause
    exit /b 1
)

REM Create .env file if it doesn't exist
if not exist .env (
    echo Creating .env file from .env.example...
    copy .env.example .env
    echo Please edit .env file with your configuration before continuing.
    pause
)

REM Create necessary directories
echo Creating directories...
if not exist data\postgres mkdir data\postgres
if not exist data\elasticsearch mkdir data\elasticsearch
if not exist data\redis mkdir data\redis
if not exist logs mkdir logs
if not exist reports mkdir reports
if not exist rules\sigma mkdir rules\sigma
if not exist data\mitre-attack mkdir data\mitre-attack

REM Start Docker services
echo Starting Docker services...
docker-compose up -d

REM Wait for services to be ready
echo Waiting for services to start...
timeout /t 30 /nobreak

REM Check if services are running
echo Checking service health...
docker-compose ps

echo.
echo ================================================
echo Backend Setup
echo ================================================
echo.

REM Setup Python backend
if not exist backend\venv (
    echo Creating Python virtual environment...
    cd backend
    python -m venv venv
    call venv\Scripts\activate.bat

    echo Installing Python dependencies...
    python -m pip install --upgrade pip
    pip install -r ..\requirements.txt

    echo Backend setup complete!
    cd ..
) else (
    echo Virtual environment already exists. Skipping...
)

echo.
echo ================================================
echo Frontend Setup
echo ================================================
echo.

REM Setup React frontend
if not exist frontend\node_modules (
    echo Installing frontend dependencies...
    cd frontend
    call npm install
    echo Frontend setup complete!
    cd ..
) else (
    echo Node modules already installed. Skipping...
)

echo.
echo ================================================
echo Setup Complete!
echo ================================================
echo.
echo Services running:
echo   - PostgreSQL: localhost:5432
echo   - Elasticsearch: localhost:9200
echo   - Kibana: localhost:5601
echo   - Redis: localhost:6380
echo.
echo IMPORTANT: Don't forget to add your Groq API key to .env file!
echo Get your free API key at: https://console.groq.com/keys
echo.
echo To start the backend:
echo   cd backend
echo   venv\Scripts\activate.bat
echo   uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
echo.
echo To start the frontend:
echo   cd frontend
echo   npm start
echo.
echo Access the application at:
echo   Frontend: http://localhost:3000
echo   Backend API: http://localhost:8000
echo   API Docs: http://localhost:8000/docs
echo.
echo ================================================
pause
