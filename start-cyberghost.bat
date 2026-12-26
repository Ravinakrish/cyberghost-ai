@echo off
title CyberGhost AI - Local Server
cd /d "%~dp0"

echo Starting CyberGhost AI on http://127.0.0.1:4173 ...
echo Keep this window open while using the app. Press Ctrl+C or close to stop.
echo.

start "" "http://127.0.0.1:4173"
python -c "import http.server, os, functools; SPA = type('SPA', (http.server.SimpleHTTPRequestHandler,), {'do_GET': lambda self: (setattr(self, 'path', '/index.html') if (not os.path.exists(self.translate_path(self.path)) or (os.path.isdir(self.translate_path(self.path)) and not os.path.exists(os.path.join(self.translate_path(self.path), 'index.html')))) else None, http.server.SimpleHTTPRequestHandler.do_GET(self))[1]}); http.server.ThreadingHTTPServer(('127.0.0.1', 4173), functools.partial(SPA, directory=r'%~dp0dist')).serve_forever()"
pause
