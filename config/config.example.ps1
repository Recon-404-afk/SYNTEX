# Optional. Copy to config.local.ps1 and dot-source the copy before starting app.py.
# The default DB is instance/syntex.db. Uncomment to use a separate file.
# $env:SYNTEX_DB_PATH = Join-Path (Split-Path -Parent $PSScriptRoot) 'instance\syntex.local.db'

# SYNTEX_SECRET_KEY is optional. By default, app.py generates a new key at startup.
# For a stable session key, set SYNTEX_SECRET_KEY privately in your environment.
# Keep its value out of source control.
