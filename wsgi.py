"""Production entry point. Only the secured application is exposed."""
from app import create_app

app = create_app()
