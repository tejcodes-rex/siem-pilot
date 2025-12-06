#!/bin/bash

# SIEM Pilot - Setup Script

echo "================================================"
echo "SIEM Pilot - Automated Setup"
echo "================================================"
echo ""

# Check if Docker is installed
if ! command -v docker &> /dev/null; then
    echo "Error: Docker is not installed. Please install Docker first."
    exit 1
fi

if ! command -v docker-compose &> /dev/null; then
    echo "Error: Docker Compose is not installed. Please install Docker Compose first."
    exit 1
fi

# Create .env file if it doesn't exist
if [ ! -f .env ]; then
    echo "Creating .env file from .env.example..."
    cp .env.example .env
    echo "Please edit .env file with your configuration before continuing."
    echo "Press Enter to continue..."
    read
fi

# Create necessary directories
echo "Creating directories..."
mkdir -p data/postgres data/elasticsearch data/redis
mkdir -p logs reports rules/sigma data/mitre-attack

# Start Docker services
echo "Starting Docker services..."
docker-compose up -d

# Wait for services to be ready
echo "Waiting for services to start..."
sleep 30

# Check if services are running
echo "Checking service health..."
docker-compose ps

echo ""
echo "================================================"
echo "Backend Setup"
echo "================================================"
echo ""

# Setup Python backend
if [ ! -d "backend/venv" ]; then
    echo "Creating Python virtual environment..."
    cd backend
    python3 -m venv venv
    source venv/bin/activate

    echo "Installing Python dependencies..."
    pip install --upgrade pip
    pip install -r ../requirements.txt

    echo "Backend setup complete!"
    cd ..
else
    echo "Virtual environment already exists. Skipping..."
fi

echo ""
echo "================================================"
echo "Frontend Setup"
echo "================================================"
echo ""

# Setup React frontend
if [ ! -d "frontend/node_modules" ]; then
    echo "Installing frontend dependencies..."
    cd frontend
    npm install
    echo "Frontend setup complete!"
    cd ..
else
    echo "Node modules already installed. Skipping..."
fi

echo ""
echo "================================================"
echo "Setup Complete!"
echo "================================================"
echo ""
echo "Services running:"
echo "  - PostgreSQL: localhost:5432"
echo "  - Elasticsearch: localhost:9200"
echo "  - Kibana: localhost:5601"
echo "  - Redis: localhost:6380"
echo ""
echo "IMPORTANT: Don't forget to add your Groq API key to .env file!"
echo "Get your free API key at: https://console.groq.com/keys"
echo ""
echo "To start the backend:"
echo "  cd backend"
echo "  source venv/bin/activate  # On Windows: venv\\Scripts\\activate"
echo "  uvicorn app.main:app --reload --host 0.0.0.0 --port 8000"
echo ""
echo "To start the frontend:"
echo "  cd frontend"
echo "  npm start"
echo ""
echo "Access the application at:"
echo "  Frontend: http://localhost:3000"
echo "  Backend API: http://localhost:8000"
echo "  API Docs: http://localhost:8000/docs"
echo ""
echo "================================================"
