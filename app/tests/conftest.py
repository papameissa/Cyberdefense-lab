import sys
from pathlib import Path

# Permet "from app import create_app" quand pytest est lance depuis la racine du depot
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
