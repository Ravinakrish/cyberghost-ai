@echo off
cd /d "%~dp0"
where npm >nul 2>nul
if %errorlevel%==0 (
  echo Starting CyberGhost AI dev server on http://127.0.0.1:5173 ...
  start "" http://127.0.0.1:5173
  npm run dev
  exit /b
)
echo npm not found; serving built dist/ on http://127.0.0.1:4173 ...
start "" http://127.0.0.1:4173
python -c "exec(open(r'%~f0',encoding='utf-8').read().split('#__PY__')[-1])"
exit /b
#__PY__
import functools, http.server, os
class SPAHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        p = self.translate_path(self.path)
        if not os.path.exists(p) or (os.path.isdir(p) and not os.path.exists(os.path.join(p, 'index.html'))):
            self.path = '/index.html'
        return super().do_GET()
http.server.ThreadingHTTPServer(('127.0.0.1', 4173), functools.partial(SPAHandler, directory='dist')).serve_forever()
