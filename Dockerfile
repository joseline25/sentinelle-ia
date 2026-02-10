# 1. On part d'une image Python légère (Slim) pour réduire la surface d'attaque
FROM python:3.11-slim

# 2. On définit le dossier de travail dans le conteneur
WORKDIR /app

# 3. Optimisation du cache Docker : on copie d'abord les requirements
# Si tu changes ton code mais pas les libs, Docker ne refera pas cette étape (gain de temps)
COPY requirements.txt .

# 4. Installation des dépendances
RUN pip install --no-cache-dir -r requirements.txt

# 5. On copie le reste du code source
COPY . .

# 6. On expose le port 8000 (celui de FastAPI)
EXPOSE 8000

# 7. Commande de démarrage
# IMPORTANT : --host 0.0.0.0 est obligatoire dans Docker (sinon c'est inaccessible de l'extérieur)
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]