import json
import time
from rich.console import Console
from rich.table import Table
from rich.progress import track
from analyzer import analyze_log
from normalizer import LogNormalizer # On importe notre nouveau script

console = Console()

def run_scan():
    # 1. ÉTAPE DE NORMALISATION
    normalizer = LogNormalizer()
    normalized_file = normalizer.run() # Génère normalized_logs.json
    
    # 2. CHARGEMENT DES DONNÉES PROPRES
    try:
        with open(normalized_file, 'r') as f:
            logs = json.load(f)
    except FileNotFoundError:
        console.print("[red]Erreur : Impossible de lire le fichier normalisé.[/red]")
        return

    threats_found = []
    
    console.print(f"\n[bold blue] Analyse IA sur {len(logs)} événements normalisés...[/bold blue]")

    # 3. ANALYSE IA
    for entry in track(logs, description="Scan en cours..."):
        log_content = entry['content']
        
        # DEBUG : On affiche ce qu'on envoie (pour être sûr)
        # console.print(f"[dim]Analyse de : {log_content[:50]}...[/dim]")

        result = analyze_log(log_content)

        # afficher l'erreur si l'IA a planté (ex: dépassement de token, problème de format, etc.)
        if "error" in result:
            console.print(f"[bold yellow] Erreur API sur {entry['original_source']} : {result['error']}[/bold yellow]")
            time.sleep(5) # On attend plus longtemps si Google sature
            continue

        if result.get("is_threat"):
            threats_found.append({
                "source_file": entry['original_source'], # On sait d'où ça vient !
                "log": log_content,
                "type": result.get("threat_type"),
                "confidence": result.get("confidence_score"),
                "remediation": result.get("remediation")
            })
            console.print(f"[bold red] MENACE ![/bold red] ({entry['original_source']}) : {result.get('threat_type')}")
        
        # Rate Limiting
        time.sleep(10) # 4 secondes entre chaque requête pour éviter les blocages

    # 4. RAPPORT FINAL
    if threats_found:
        table = Table(title=" Rapport Sentinelle - Multi-Sources")

        table.add_column("Source", style="yellow")
        table.add_column("Type Menace", style="red")
        table.add_column("Log Normalisé", style="white")
        table.add_column("Remédiation", style="green")

        for threat in threats_found:
            short_log = (threat['log'][:40] + '...') if len(threat['log']) > 40 else threat['log']
            table.add_row(
                threat['source_file'],
                threat['type'],
                short_log,
                threat['remediation']
            )

        console.print(table)
    else:
        console.print("[green]R.A.S. Aucun fichier compromis.[/green]")

if __name__ == "__main__":
    run_scan()