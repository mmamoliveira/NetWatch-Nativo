@echo off
setlocal
cd /d "%~dp0"
echo.
echo NetWatch 3.5 - gerador do executavel Windows
echo =================================================
if not exist "monitor_ping.py" goto missing
if not exist "NetWatch.ico" goto missing
if not exist "version_info.txt" goto missing
set "MODE=--onefile"
set "OUTPUT=dist\NetWatch.exe"
if /I "%~1"=="pasta" (
  set "MODE=--onedir"
  set "OUTPUT=dist\NetWatch\NetWatch.exe"
)
if exist ".buildvenv\Scripts\python.exe" goto check_python
where py >nul 2>&1
if errorlevel 1 goto try_python
py -3.12 -c "import tkinter" >nul 2>&1
if errorlevel 1 goto try_py3
py -3.12 -m venv ".buildvenv"
if errorlevel 1 goto fail
goto check_python
:try_py3
py -3 -c "import tkinter; import sys; assert sys.version_info >= (3,10)" >nul 2>&1
if errorlevel 1 goto try_python
py -3 -m venv ".buildvenv"
if errorlevel 1 goto fail
goto check_python
:try_python
where python >nul 2>&1
if errorlevel 1 goto no_python
python -c "import tkinter; import sys; assert sys.version_info >= (3,10)" >nul 2>&1
if errorlevel 1 goto no_python
python -m venv ".buildvenv"
if errorlevel 1 goto fail
:check_python
".buildvenv\Scripts\python.exe" -c "import tkinter; import sys; assert sys.version_info >= (3,10)"
if errorlevel 1 goto no_python
echo Instalando ferramentas de compilacao no ambiente local...
".buildvenv\Scripts\python.exe" -m pip install "pyinstaller>=6.11,<7"
if errorlevel 1 goto fail
if not exist "build" mkdir "build"
".buildvenv\Scripts\python.exe" -m PyInstaller --noconfirm --clean %MODE% --windowed --name NetWatch --icon "%~dp0NetWatch.ico" --version-file "%~dp0version_info.txt" --distpath "dist" --workpath "build" --specpath "build" "monitor_ping.py"
if errorlevel 1 goto fail
if not exist "%OUTPUT%" goto fail
echo.
echo Compilacao concluida: %OUTPUT%
echo O aplicativo compilado nao precisa do Python instalado.
pause
exit /b 0
:missing
echo Arquivos ausentes. Extraia o ZIP inteiro antes de executar este BAT.
goto fail
:no_python
echo Instale Python 3.12 de 64 bits com Tcl/Tk, ou outra versao 3.10+ compativel.
echo Depois execute este BAT novamente.
:fail
echo.
echo Nao foi possivel gerar o executavel. Revise a mensagem anterior.
pause
exit /b 1
