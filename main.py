from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from analyzer import analyze_log, SecurityAnalysis 

# Initialisation de l'API
app = FastAPI(
    title="Sentinelle AI API",
    description="API de détection d'intrusions basée sur l'IA (DevSecOps Project)",
    version="1.0.0"
)

# Modèle de données pour l'entrée (ce que l'utilisateur doit envoyer)
class LogRequest(BaseModel):
    log_line: str

# Endpoint (la "porte" de ton API)
@app.post("/analyze", response_model=SecurityAnalysis)
async def analyze_endpoint(request: LogRequest):
    """
    Reçoit une ligne de log et renvoie l'analyse de sécurité.
    """
    if not request.log_line:
        raise HTTPException(status_code=400, detail="La ligne de log ne peut pas être vide")
    
    # Appel à notre fonction IA (celle du fichier analyzer.py)
    result = analyze_log(request.log_line)
    
    # Gestion d'erreur si l'IA a planté
    if "error" in result:
        raise HTTPException(status_code=500, detail=result["error"])
        
    return result

# Endpoint de santé (Health Check) - Crucial pour Kubernetes plus tard !
@app.get("/health")
async def health_check():
    return {"status": "healthy", "service": "sentinelle-ai"}