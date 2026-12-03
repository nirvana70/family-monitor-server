"""WSGI entry point for PythonAnywhere / gunicorn / any WSGI host.

On PythonAnywhere:
  1. Upload server.py, wsgi.py, dashboard.html (and optionally GPS_Mayachok_IP.apk)
     to /home/<USERNAME>/family_monitor/
  2. In Web -> WSGI configuration file, replace contents with:

     import os, sys
     sys.path.insert(0, '/home/<USERNAME>/family_monitor')
     os.environ['BEACON_TOKEN'] = 'your-secret-token'   # <-- поставьте свой пароль!
     from wsgi import application
"""
from server import make_wsgi_app

# In cloud deployment dashboard login is enabled by default for family privacy.
application = make_wsgi_app(require_dash_auth=True)
