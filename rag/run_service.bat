@echo off
rem ============================================================
rem  PTS RAG 知识库服务
rem
rem  只监听 127.0.0.1。不要改成 0.0.0.0 —— 里面是历次评估的
rem  发现摘要与报告片段。
rem
rem  Keep this file ASCII-only: cmd.exe reads .bat in the OEM
rem  code page, and UTF-8 Chinese would corrupt command parsing.
rem ============================================================

setlocal
cd /d "%~dp0\.."

set "PYTHON=%~dp0..\.venv\Scripts\python.exe"
if not exist "%PYTHON%" (
    echo [ERROR] Python not found: %PYTHON%
    echo         Edit PYTHON in this script, or install the venv first.
    exit /b 1
)

rem ---- default settings, override by setting them before running ----
if "%PTS_RAG_PORT%"=="" set "PTS_RAG_PORT=8765"
if "%PTS_RAG_HOST%"=="" set "PTS_RAG_HOST=127.0.0.1"
if "%PTS_RAG_DATA%"=="" set "PTS_RAG_DATA=rag_data"

echo ============================================================
echo   PTS RAG knowledge base service
echo ============================================================
echo   listen : %PTS_RAG_HOST%:%PTS_RAG_PORT%
echo   data   : %CD%\%PTS_RAG_DATA%
echo   python : %PYTHON%
echo.
echo   Endpoints:
echo     GET  /health            service status and backend
echo     GET  /stats             document counts per collection
echo     POST /ingest            store documents (sanitized)
echo     POST /preview           dry-run the sanitizer
echo     POST /query             retrieve
echo     DEL  /collection/{name} drop a collection
echo.
echo   Press Ctrl+C to stop.
echo ============================================================
echo.

"%PYTHON%" -m uvicorn pts_rag.service:app --host "%PTS_RAG_HOST%" --port "%PTS_RAG_PORT%" --app-dir "%CD%\rag"

endlocal
