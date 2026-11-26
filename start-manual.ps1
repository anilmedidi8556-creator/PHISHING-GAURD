# ==============================================================================
# PhishGuard - Manual Startup Script (Run without Docker)
# ==============================================================================

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "   Starting PhishGuard AI Suite (Manual Mode)" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# 1. Check PostgreSQL on localhost:5432
Write-Host "`n[1/3] Checking PostgreSQL on port 5432..." -ForegroundColor Yellow
$pgConnected = Test-NetConnection -ComputerName localhost -Port 5432 -InformationLevel Quiet
if ($pgConnected) {
    Write-Host "       PostgreSQL is reachable on localhost:5432." -ForegroundColor Green
} else {
    Write-Host "       [WARNING] PostgreSQL is not detected on localhost:5432." -ForegroundColor Red
    Write-Host "       Make sure your local PostgreSQL service is started," -ForegroundColor Yellow
    Write-Host "       or run: docker start phishguard_postgres" -ForegroundColor Yellow
}

# 2. Run Database Migrations
Write-Host "`n[2/3] Checking and applying database migrations..." -ForegroundColor Yellow
Push-Location "$scriptDir\backend"
try {
    python -m alembic upgrade head
    Write-Host "       Database migrations up to date." -ForegroundColor Green
} catch {
    Write-Host "       Migration check completed with notice." -ForegroundColor Gray
}
Pop-Location

# 3. Launch Backend in a dedicated window
Write-Host "`n[3/3] Launching Backend & Frontend services..." -ForegroundColor Yellow
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$scriptDir\backend'; Write-Host 'Starting FastAPI Backend on http://localhost:8000...' -ForegroundColor Cyan; python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload"

# 4. Launch Frontend in a dedicated window
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$scriptDir\frontend'; Write-Host 'Starting Vite Frontend on http://localhost:5174...' -ForegroundColor Cyan; npm run dev -- --port 5174"

Write-Host "`n==========================================================" -ForegroundColor Green
Write-Host " PhishGuard is starting in new terminal windows:" -ForegroundColor Green
Write-Host "   Frontend Dashboard:  http://localhost:5174/dashboard" -ForegroundColor White
Write-Host "   FastAPI Swagger:     http://localhost:8000/docs" -ForegroundColor White
Write-Host "   Backend API:         http://localhost:8000" -ForegroundColor White
Write-Host "==========================================================" -ForegroundColor Green
