#!/bin/bash

clear
echo -e "\e[35m=== CRÉATEUR D'INTERFACE WEB POUR LOGS APACHE ===\e[0m"
read -r -p "Veuillez entrer le chemin complet du répertoire Apache à analyser : " ApachePath

# Nettoyage du chemin Windows vers le format Bash
ApachePath=$(echo "$ApachePath" | sed 's/\\/\//g' | sed -E 's/^([A-Za-z]):/\/\L\1/')

if [ ! -d "$ApachePath" ]; then
    echo -e "\n\e[31m[ERREUR] Le chemin n'existe pas : '$ApachePath'\e[0m"
    exit 1
fi

OutDir="./web_analyzer"
mkdir -p "$OutDir"
TmpRawFile="$OutDir/raw_extracted.tmp"
JsonFile="$OutDir/data.json"
HtmlFile="$OutDir/analyseur_interactif.html"

echo -e "\n\e[33m[1/4] Extraction brute des données (Format ultra-compatible)...\e[0m"

# Étape 1 : Extraction brute via AWK
awk '
{
    gsub(/\r/, "", $0)
    
    date_raw = "-"
    match($0, /\[[^\]]+\]/)
    if (RLENGTH > 0) {
        date_raw = substr($0, RSTART+1, RLENGTH-2)
    }
    
    req_raw = "-"
    match($0, /"[^"]+"/)
    if (RLENGTH > 0) {
        req_raw = substr($0, RSTART+1, RLENGTH-2)
    }
    
    split($0, arr, "\"")
    referer = arr[4] ? arr[4] : "-"
    if (referer == "" || referer == "-") { referer = "Direct / Aucun" }
    
    status = "-"
    for(i=2; i<=NF; i++) {
        if($i ~ /^[1-5][0-9][0-9]$/) {
            status = $i
            break
        }
    }
    
    if (date_raw != "-") {
        printf "%s|%s|%s|%s|%s\n", $1, date_raw, req_raw, status, referer
    }
}' "$ApachePath"/* 2>/dev/null > "$TmpRawFile"


echo -e "\e[33m[2/4] Parsing intelligent, conversion Zulu & JSON via Python...\e[0m"

# Étape 2 : Script Python avec gestion du fuseau horaire UTC/Zulu
cat << 'EOF' > "$OutDir/convert.py"
import json
import sys
import os
from datetime import datetime, timezone, timedelta

tmp_file = "raw_extracted.tmp"
json_file = "data.json"

logs = []
if not os.path.exists(tmp_file):
    print("Erreur: Fichier temporaire introuvable.")
    sys.exit(1)

# Fonction pour convertir la date Apache en format ISO Zulu
def parse_to_zulu(date_str):
    try:
        # Format Apache: "03/Mar/2026:10:44:07 +0100"
        # On sépare la date et le décalage horaire
        base_date, tz_offset = date_str.split(' ')
        dt = datetime.strptime(base_date, "%d/%b/%Y:%H:%M:%S")
        
        # Calcul du décalage horaire (ex: +0100 ou -0500)
        sign = 1 if tz_offset[0] == '+' else -1
        hours = int(tz_offset[1:3])
        minutes = int(tz_offset[3:5])
        
        # Application du fuseau horaire d'origine
        tz = timezone(timedelta(hours=sign*hours, minutes=sign*minutes))
        dt = dt.replace(tzinfo=tz)
        
        # Conversion finale en UTC (Zulu)
        dt_utc = dt.astimezone(timezone.utc)
        return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    except:
        return date_str # Retour de la date brute en cas d'anomalie

with open(tmp_file, 'r', encoding='utf-8', errors='ignore') as f:
    for line in f:
        line = line.strip()
        if not line: continue
        
        parts = line.split('|')
        if len(parts) >= 5:
            ip = parts[0]
            date_zulu = parse_to_zulu(parts[1])
            req_full = parts[2]
            status = parts[3]
            referer = parts[4]
            
            req_parts = req_full.split(' ')
            method = req_parts[0] if len(req_parts) > 0 else '-'
            url = req_parts[1] if len(req_parts) > 1 else '-'
            
            if url == '-' and method == '-': continue
            
            logs.append({
                'ip': ip,
                'date': date_zulu,
                'method': method,
                'url': url,
                'status': status,
                'referer': referer
            })

with open(json_file, 'w', encoding='utf-8') as out:
    json.dump(logs, out, indent=2, ensure_ascii=False)

print(f"-> {len(logs)} lignes de logs traitées et converties en Zulu (UTC).")
EOF

# Exécution du script Python
cd "$OutDir" || exit 1
python convert.py
rm -f convert.py raw_extracted.tmp
cd ".." || exit 1


echo -e "\e[33m[3/4] Génération de l'application Web interactive (Multi-mots & Infobulles)...\e[0m"

# Étape 3 : Écriture de la page Web autonome
cat << 'EOF' > "$HtmlFile"
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>Analyseur de Logs Avancé</title>
    <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; margin: 20px; background: #f4f6f9; color: #333; }
        .container { max-width: 1600px; margin: auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.05); }
        h1 { color: #2c3e50; margin-top: 0; padding-bottom: 10px; border-bottom: 2px solid #eee; }
        .filter-panel { background: #f8fafc; border: 1px solid #e2e8f0; padding: 15px; border-radius: 6px; margin-bottom: 20px; display: flex; flex-wrap: wrap; gap: 15px; align-items: flex-end; }
        .filter-group { display: flex; flex-direction: column; gap: 5px; }
        .filter-group label { font-weight: 600; font-size: 13px; color: #475569; }
        input, select { padding: 8px 12px; border: 1px solid #cbd5e1; border-radius: 4px; font-size: 14px; outline: none; }
        input[type="text"] { min-width: 250px; }
        .inline-checkbox { display: flex; align-items: center; gap: 6px; font-size: 13px; cursor: pointer; margin-top: 5px; color: #dc2626; font-weight: bold; }
        .exclude-input { border-color: #fca5a5; background-color: #fef2f2; }
        .helper-text { font-size: 11px; color: #64748b; margin-top: -2px; }
        
        /* Table et mise en page */
        table { width: 100%; border-collapse: collapse; margin-top: 15px; background: white; table-layout: fixed; }
        th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #e2e8f0; font-size: 13px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        th:nth-child(1), td:nth-child(1) { width: 15%; } /* Date Zulu */
        th:nth-child(2), td:nth-child(2) { width: 12%; } /* IP */
        th:nth-child(3), td:nth-child(3) { width: 8%; }  /* Méthode */
        th:nth-child(4), td:nth-child(4) { width: 35%; } /* URL */
        th:nth-child(5), td:nth-child(5) { width: 8%; }  /* Statut */
        th:nth-child(6), td:nth-child(6) { width: 22%; } /* Referer */
        th { background: #1e293b; color: white; cursor: pointer; user-select: none; position: relative; }
        th:hover { background: #334155; }
        tr:hover { background: #f1f5f9; }
        
        /* Gestion des statuts */
        .status { font-weight: bold; padding: 2px 6px; border-radius: 4px; font-size: 12px; }
        .status-2xx { background: #dcfce7; color: #166534; }
        .status-3xx { background: #fef9c3; color: #854d0e; }
        .status-4xx { background: #fee2e2; color: #991b1b; }
        .status-5xx { background: #f3e8ff; color: #6b21a8; }
        
        /* Pagination */
        .meta-info { display: flex; justify-content: space-between; align-items: center; margin-top: 15px; background: #f8fafc; padding: 10px; border-radius: 6px; }
        .pagination { display: flex; gap: 5px; }
        .pagination button { padding: 6px 12px; border: 1px solid #cbd5e1; background: white; cursor: pointer; border-radius: 4px; font-weight: 500; }
        .pagination button:hover { background: #f1f5f9; }
        .pagination button.active { background: #3b82f6; color: white; border-color: #3b82f6; }
        
        /* INFOBULLE / TOOLTIP AVANCÉ COUPE-TEXTE */
        .has-tooltip { position: relative; cursor: help; }
        .has-tooltip:hover::after {
            content: attr(data-tooltip);
            position: absolute;
            z-index: 999;
            left: 10px;
            top: 25px;
            background: #0f172a;
            color: #fff;
            padding: 8px 12px;
            border-radius: 6px;
            font-size: 12px;
            white-space: normal;
            word-break: break-all;
            max-width: 500px;
            box-shadow: 0 10px 15px -3px rgba(0,0,0,0.3);
            border: 1px solid #334155;
        }
    </style>
</head>
<body>

<div class="container">
    <h1>Analyseur de Logs Avancé (Format ISO Zulu UTC)</h1>
    
    <div class="filter-panel">
        <div class="filter-group">
            <label>Filtrer par IP :</label>
            <input type="text" id="filterIP" placeholder="Ex: 192.168" oninput="updateFilters()">
            <label class="inline-checkbox"><input type="checkbox" id="notIP" onchange="updateFilters()"> Inverser (NOT)</label>
        </div>
        
        <div class="filter-group">
            <label style="color: #16a34a;">Afficher si l'URL contient (Mots séparés par espace) :</label>
            <input type="text" id="filterURL" placeholder="Ex: .php admin secure" oninput="updateFilters()">
            <span class="helper-text">Affiche si l'URL contient TOUS les mots</span>
        </div>

        <div class="filter-group">
            <label style="color: #b91c1c;">Masquer si l'URL contient (Mots séparés par espace) :</label>
            <input type="text" id="excludeURL" class="exclude-input" placeholder="Ex: .css .png assets" oninput="updateFilters()">
            <span class="helper-text">Masque si l'URL contient AU MOINS un des mots</span>
        </div>
        
        <div class="filter-group">
            <label>Code Statut :</label>
            <select id="filterStatus" onchange="updateFilters()">
                <option value="ALL">Tous les statuts</option>
                <option value="2xx">Succès (2xx)</option>
                <option value="3xx">Redirections (3xx)</option>
                <option value="4xx">Erreurs Client (4xx)</option>
                <option value="5xx">Erreurs Serveur (5xx)</option>
            </select>
            <label class="inline-checkbox"><input type="checkbox" id="notStatus" onchange="updateFilters()"> Inverser (NOT)</label>
        </div>
        
        <div class="filter-group">
            <label>Lignes par page :</label>
            <select id="pageSize" onchange="changePageSize()">
                <option value="50">50</option>
                <option value="100">100</option>
                <option value="500">500</option>
            </select>
        </div>
    </div>

    <div class="meta-info">
        <div id="counter">Chargement des données...</div>
        <div class="pagination" id="paginationBox"></div>
    </div>

    <table>
        <thead>
            <tr>
                <th onclick="sortTable('date')">Date / Heure (Zulu)</th>
                <th onclick="sortTable('ip')">Adresse IP</th>
                <th onclick="sortTable('method')">Méthode</th>
                <th onclick="sortTable('url')">Requête URL</th>
                <th onclick="sortTable('status')">Statut</th>
                <th onclick="sortTable('referer')">Référent (Referer)</th>
            </tr>
        </thead>
        <tbody id="logTableBody"></tbody>
    </table>
</div>

<script>
    let allLogs = [];
    let filteredLogs = [];
    let currentPage = 1;
    let pageSize = 50;
    let currentSort = { key: 'date', asc: false };

    fetch('data.json')
        .then(response => response.json())
        .then(data => {
            allLogs = data;
            filteredLogs = [...allLogs];
            updateFilters();
        })
        .catch(err => {
            document.getElementById('counter').innerText = "Erreur lors du chargement de data.json";
            console.error(err);
        });

    function updateFilters() {
        const ipVal = document.getElementById('filterIP').value.trim().toLowerCase();
        
        // Découpage des mots-clés par les espaces pour l'inclusion et l'exclusion
        const urlKeywords = document.getElementById('filterURL').value.trim().toLowerCase().split(/\s+/).filter(x => x);
        const excludeKeywords = document.getElementById('excludeURL').value.trim().toLowerCase().split(/\s+/).filter(x => x);
        
        const statusVal = document.getElementById('filterStatus').value;
        const notIP = document.getElementById('notIP').checked;
        const notStatus = document.getElementById('notStatus').checked;

        filteredLogs = allLogs.filter(log => {
            // 1. Filtrage IP
            let matchIP = ipVal === "" || log.ip.toLowerCase().includes(ipVal);
            if (notIP && ipVal !== "") matchIP = !matchIP;

            // 2. Multi-filtrage URL (Inclusion : l'URL doit contenir TOUS les mots-clés)
            let matchURL = true;
            if (urlKeywords.length > 0) {
                matchURL = urlKeywords.every(kw => log.url.toLowerCase().includes(kw));
            }

            // 3. Multi-filtrage URL (Exclusion : l'URL ne doit contenir AUCUN des mots-clés)
            let excludeURL = false;
            if (excludeKeywords.length > 0) {
                excludeURL = excludeKeywords.some(kw => log.url.toLowerCase().includes(kw));
            }

            // 4. Filtrage Statut
            let matchStatus = true;
            if (statusVal !== "ALL") {
                if (statusVal === "2xx") matchStatus = log.status.startsWith("2");
                else if (statusVal === "3xx") matchStatus = log.status.startsWith("3");
                else if (statusVal === "4xx") matchStatus = log.status.startsWith("4");
                else if (statusVal === "5xx") matchStatus = log.status.startsWith("5");
            }
            if (notStatus && statusVal !== "ALL") matchStatus = !matchStatus;

            return matchIP && matchURL && matchStatus && !excludeURL;
        });

        currentPage = 1;
        renderTable();
    }

    function sortTable(key) {
        if (currentSort.key === key) {
            currentSort.asc = !currentSort.asc;
        } else {
            currentSort.key = key;
            currentSort.asc = true;
        }

        filteredLogs.sort((a, b) => {
            let valA = a[key];
            let valB = b[key];
            if (valA < valB) return currentSort.asc ? -1 : 1;
            if (valA > valB) return currentSort.asc ? 1 : -1;
            return 0;
        });

        renderTable();
    }

    function renderTable() {
        const tbody = document.getElementById('logTableBody');
        tbody.innerHTML = "";

        const total = filteredLogs.length;
        document.getElementById('counter').innerHTML = `<b>${total}</b> ligne(s) trouvée(s) (sur un total de ${allLogs.length})`;

        const start = (currentPage - 1) * pageSize;
        const end = Math.min(start + pageSize, total);
        const pageData = filteredLogs.slice(start, end);

        pageData.forEach(log => {
            let stClass = "2xx";
            if(log.status.startsWith("3")) stClass = "3xx";
            if(log.status.startsWith("4")) stClass = "4xx";
            if(log.status.startsWith("5")) stClass = "5xx";

            // Sécurisation HTML simple pour éviter les injections de caractères spéciaux dans le Tooltip
            const safeUrl = log.url.replace(/"/g, '&quot;');
            const safeReferer = log.referer.replace(/"/g, '&quot;');

            const row = `<tr>
                <td style="font-family: monospace; color: #475569;">${log.date}</td>
                <td><b>${log.ip}</b></td>
                <td><span style="color:#0284c7;font-weight:bold;">${log.method}</span></td>
                <td class="has-tooltip" data-tooltip="${safeUrl}">${log.url}</td>
                <td><span class="status status-${stClass}">${log.status}</span></td>
                <td class="has-tooltip" data-tooltip="${safeReferer}">${log.referer}</td>
            </tr>`;
            tbody.innerHTML += row;
        });

        renderPagination(total);
    }

    function renderPagination(totalItems) {
        const box = document.getElementById('paginationBox');
        box.innerHTML = "";
        const totalPages = Math.ceil(totalItems / pageSize);
        if (totalPages <= 1) return;

        let startPage = Math.max(1, currentPage - 2);
        let endPage = Math.min(totalPages, startPage + 4);

        if (currentPage > 1) { box.innerHTML += `<button onclick="goToPage(1)">«</button>`; }

        for (let i = startPage; i <= endPage; i++) {
            box.innerHTML += `<button class="${i === currentPage ? 'active' : ''}" onclick="goToPage(${i})">${i}</button>`;
        }

        if (currentPage < totalPages) { box.innerHTML += `<button onclick="goToPage(${totalPages})">»</button>`; }
    }

    function goToPage(p) { currentPage = p; renderTable(); }
    function changePageSize() { pageSize = parseInt(document.getElementById('pageSize').value); currentPage = 1; renderTable(); }
</script>
</body>
</html>
EOF

echo -e "\e[32m-> Interface générée avec succès.\e[0m"


# =========================================================================
# [4/4] LANCEMENT DU SERVEUR ET OUVERTURE DU NAVIGATEUR AUTOMATIQUE
# =========================================================================
echo -e "\n\e[33m[4/4] Lancement automatique du serveur Web local...\e[0m"

cd "$OutDir" || exit 1
python -m http.server 8000 >/dev/null 2>&1 &
PYTHON_PID=$!

URL="http://127.0.0.1:8000/analyseur_interactif.html"
echo -e "\e[36mOuverture de l'URL : $URL dans votre navigateur...\e[0m"

if command -v start &> /dev/null; then
    start "$URL"
elif command -v xdg-open &> /dev/null; then
    xdg-open "$URL"
elif command -v open &> /dev/null; then
    open "$URL"
else
    echo -e "\e[31mImpossible d'ouvrir le navigateur automatiquement.\e[0m"
    echo -e "\e[36mVeuillez ouvrir manuellement : $URL\e[0m"
fi

echo -e "\n\e[32m=== TOUT EST PRÊT ! ===\e[0m"
echo -e "\e[35mLe serveur tourne en arrière-plan.\e[0m"
read -r -p "Appuyez sur [ENTRÉE] à tout moment pour arrêter le serveur et quitter..."

kill "$PYTHON_PID" 2>/dev/null
echo -e "\e[33mServeur Web arrêté. À bientôt !\e[0m"