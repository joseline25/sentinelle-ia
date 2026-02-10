import os
import json
from dotenv import load_dotenv
from pydantic import BaseModel, Field
from typing import Optional
from google import genai
from google.genai import types

# 1. Chargement des secrets
load_dotenv()
API_KEY = os.getenv("GEMINI_API_KEY")

if not API_KEY:
    raise ValueError("La clé API est manquante. Vérifie ton fichier .env")

# 2. Configuration du Client (Nouvelle syntaxe Google GenAI)
client = genai.Client(api_key=API_KEY)

# 3. Définition stricte de la structure de sortie (Pydantic)
class SecurityAnalysis(BaseModel):
    is_threat: bool = Field(description="True si c'est une attaque, False sinon")
    confidence_score: int = Field(description="Score de confiance de 0 à 100")
    threat_type: Optional[str] = Field(description="Type d'attaque (SQLi, XSS, RCE, etc.) ou 'None'")
    explanation: str = Field(description="Explication technique brève de l'attaque")
    remediation: Optional[str] = Field(description="Conseil pour bloquer cette attaque")

# 4. Fonction de l'Agent
def analyze_log(log_entry: str):
    # Prompt Système
    prompt_text = f"""
    Tu es Sentinelle, un expert en cybersécurité (SOC Analyst).
    Analyse le log serveur suivant. Cherche des traces d'attaques.
    
    Log à analyser : "{log_entry}"
    
    Réponds UNIQUEMENT au format JSON strict.
    """

    try:
        # Appel API avec la nouvelle syntaxe
        # On force la réponse en JSON structuré grâce à Pydantic (feature puissante de la nouvelle lib)
        response = client.models.generate_content(
            model='gemini-2.5-flash',# On utilise le modèle le plus rapide et récent
            contents=prompt_text,
            config=types.GenerateContentConfig(
                response_mime_type='application/json',
                response_schema=SecurityAnalysis
            )
        )
        
        # Avec cette méthode, response.text est déjà du JSON valide garanti par Google
        analysis_dict = json.loads(response.text)
        return analysis_dict

    except Exception as e:
        return {"error": f"Erreur d'analyse : {str(e)}"}

# --- ZONE DE TEST ---
if __name__ == "__main__":
    # Test 1 : Un log normal
    log_normal = '192.168.1.10 - - [02/Feb/2026:14:00:00] "GET /home.html HTTP/1.1" 200 1024'
    
    # Test 2 : Une attaque SQL Injection classique
    log_attaque = '10.0.0.5 - - [02/Feb/2026:14:05:00] "GET /login.php?user=admin\' OR \'1\'=\'1 HTTP/1.1" 200 500'

    print("--- Analyse Log Normal ---")
    print(json.dumps(analyze_log(log_normal), indent=2))

    print("\n--- Analyse Log Attaque ---")
    print(json.dumps(analyze_log(log_attaque), indent=2))