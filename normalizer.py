import os
import json
import csv
import re
from datetime import datetime
from rich.console import Console

console = Console()

class LogNormalizer:
    def __init__(self, logs_dir="logs", output_file="normalized_logs.json"):
        self.logs_dir = logs_dir
        self.output_file = output_file
        self.normalized_data = []

    # --- PARSER 1 : JSON ---
    def parse_json(self, filepath):
        results = []
        try:
            with open(filepath, 'r') as f:
                for line in f:
                    try:
                        data = json.loads(line)
                        # On normalise : on veut juste savoir "qui" a fait "quoi"
                        entry = {
                            "original_source": os.path.basename(filepath),
                            "format": "JSON",
                            # On concatène les champs clés pour l'IA
                            "content": f"IP: {data.get('src_ip', 'Unknown')} - Msg: {data.get('message', '')} {data.get('msg', '')}"
                        }
                        results.append(entry)
                    except json.JSONDecodeError:
                        continue
        except Exception as e:
            console.print(f"[red]Erreur JSON {filepath}: {e}[/red]")
        return results

    # --- PARSER 2 : CSV ---
    def parse_csv(self, filepath):
        results = []
        try:
            with open(filepath, 'r') as f:
                # Détection automatique du séparateur (, ou ;)
                sample = f.read(1024)
                f.seek(0)
                sniffer = csv.Sniffer()
                dialect = sniffer.sniff(sample)
                
                reader = csv.DictReader(f, dialect=dialect)
                for row in reader:
                    # On transforme la ligne CSV en phrase pour l'IA
                    # Ex: "source=1.1.1.1 action=BLOCK"
                    content_str = " ".join([f"{k}={v}" for k, v in row.items()])
                    entry = {
                        "original_source": os.path.basename(filepath),
                        "format": "CSV",
                        "content": content_str
                    }
                    results.append(entry)
        except Exception as e:
            console.print(f"[red]Erreur CSV {filepath}: {e}[/red]")
        return results

    # --- PARSER 3 : APACHE / NGINX (Regex) ---
    def parse_apache(self, filepath):
        results = []
        # Regex standard pour Common Log Format (CLF)
        # Capture: IP, Date, Method, Path, Code
        log_pattern = re.compile(r'^(\S+) \S+ \S+ \[(.*?)\] "(.*?)" (\d+) (\d+|-)')
        
        try:
            with open(filepath, 'r') as f:
                for line in f:
                    match = log_pattern.match(line)
                    if match:
                        ip, date, request, status, size = match.groups()
                        entry = {
                            "original_source": os.path.basename(filepath),
                            "format": "APACHE_CLF",
                            "content": f"IP: {ip} - Request: {request} - Status: {status}"
                        }
                        results.append(entry)
                    else:
                        # Si le regex échoue, on prend la ligne brute (Fallback)
                        results.append({
                            "original_source": os.path.basename(filepath),
                            "format": "RAW_TEXT",
                            "content": line.strip()
                        })
        except Exception as e:
            console.print(f"[red]Erreur Log {filepath}: {e}[/red]")
        return results

    def run(self):
        console.print(f"[bold blue] Démarrage de la normalisation depuis ./{self.logs_dir}...[/bold blue]")
        
        if not os.path.exists(self.logs_dir):
            console.print(f"[red]Dossier {self.logs_dir} introuvable ![/red]")
            return []

        for filename in os.listdir(self.logs_dir):
            filepath = os.path.join(self.logs_dir, filename)
            
            if filename.endswith('.json'):
                console.print(f"   Lecture JSON: {filename}")
                self.normalized_data.extend(self.parse_json(filepath))
            
            elif filename.endswith('.csv'):
                console.print(f"   Lecture CSV: {filename}")
                self.normalized_data.extend(self.parse_csv(filepath))
            
            elif filename.endswith('.log') or filename.endswith('.txt'):
                console.print(f"   Lecture Log Web: {filename}")
                self.normalized_data.extend(self.parse_apache(filepath))
            
            else:
                console.print(f"[yellow]   Fichier ignoré (format inconnu): {filename}[/yellow]")

        # Sauvegarde du fichier consolidé
        with open(self.output_file, 'w') as f:
            json.dump(self.normalized_data, f, indent=2)

        console.print(f"[bold green] Normalisation terminée ! {len(self.normalized_data)} logs consolidés dans {self.output_file}[/bold green]")
        return self.output_file

if __name__ == "__main__":
    normalizer = LogNormalizer()
    normalizer.run()