@echo off
setlocal
cd /d "%~dp0"
echo.
echo  Sentinel Graph setup
echo  --------------------
echo  Use letters and numbers only for the passwords (no spaces, no symbols).
echo.
if not exist docker-compose.app.yml (echo Put this file inside E:\sentinel Graph, next to docker-compose.app.yml, and run it again. & pause & exit /b 1)
set /p AU=Admin user name (for example erika): 
set /p AP=Admin password: 
set /p VU=Viewer user name (for example viewer): 
set /p VP=Viewer password: 
if "%AU%"=="" goto bad
if "%AP%"=="" goto bad
if "%VU%"=="" goto bad
if "%VP%"=="" goto bad
set SEC=%RANDOM%%RANDOM%%RANDOM%%RANDOM%sentinel%RANDOM%%RANDOM%
if exist .env del /F /Q .env
> .env echo SENTINEL_ADMIN_USER=%AU%
>> .env echo SENTINEL_ADMIN_PASSWORD=%AP%
>> .env echo SENTINEL_VIEWER_USER=%VU%
>> .env echo SENTINEL_VIEWER_PASSWORD=%VP%
>> .env echo SENTINEL_SECRET=%SEC%
echo.
echo  .env written. Checking it has 5 lines and no spaces in the names:
for /f "tokens=1 delims==" %%K in (.env) do echo    %%K
echo.
if not exist .gitignore (echo .env> .gitignore) else (findstr /x /c:".env" .gitignore >nul || echo .env>> .gitignore)
echo  .env is listed in .gitignore so it will not go to GitHub.
echo.
echo  Starting Sentinel Graph (first build takes a few minutes)...
docker compose -f docker-compose.app.yml down
docker compose -f docker-compose.app.yml up --build -d
echo.
echo  When it finishes, open http://localhost:8000/dashboard/ and press Ctrl+F5.
echo  Sign in with the admin name and password you just typed.
pause
exit /b 0
:bad
echo.
echo  Nothing may be empty. Run the script again.
pause
exit /b 1