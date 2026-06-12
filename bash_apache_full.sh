#!/bin/bash

# Nettoyage de l'écran
clear

# =========================================================================
# DEMANDE INTERACTIVE DU RÉPERTOIRE APACHE (Gestion robuste des antislashs)
# =========================================================================
echo -e "\e[35m=== ANALYSEUR DE LOGS APACHE INTERACTIF (GREP/BASH) ===\e[0m"
# Le drapeau -r permet de lire les antislashs sans les supprimer
read -r -p "Veuillez entrer le chemin complet du répertoire Apache à analyser : " ApachePath

# Nettoyage et conversion automatique du chemin Windows (ex: D:\share2\apache2 -> /d/share2/apache2)
ApachePath=$(echo "$ApachePath" | sed 's/\\/\//g' | sed -E 's/^([A-Za-z]):/\/\L\1/')

if [ ! -d "$ApachePath" ]; then
    echo -e "\n\e[31m[ERREUR] Le chemin spécifié n'existe pas ou est invalide : '$ApachePath'\e[0m"
    exit 1
fi

# Configuration des variables globales
KeywordFile="./keyword.txt"
if [ ! -f "$KeywordFile" ]; then
    echo -e "user\npassword\n==" > "$KeywordFile"
fi

# Boucle principale du Menu
while true; do
    clear
    echo -e "\e[35m=== RÉPERTOIRE ACTIF : $ApachePath ===\e[0m\n"
    echo -e "\e[33mA) [TOUT EXÉCUTER] Lancer les étapes 1 à 9 d'affilée\e[0m"
    echo "1) Étape 1 : Extraction des archives .gz"
    echo "2) Étape 2 : Extraction des IP uniques (.txt)"
    echo "3) Étape 3 : Volumétrie par IP et requêtes (.csv)"
    echo "4) Étape 4 : Top 100 des requêtes les plus lourdes (.csv)"
    echo "5) Étape 5 : Analyse Path Traversal (.txt)"
    echo "6) Étape 6 : Recherche Injections SQL/XSS (.txt)"
    echo "7) Étape 7 : Extraction par mots-clés (.csv)"
	echo "8) Étape 8 : Extraction par mots-clés (.csv) /URL"
    echo "9) Étape 9 : Classement des User-Agents par IP (.csv)"
    echo "10) Étape 10 : Rapport HTML (Statistiques globales)"
    echo "11) Étape 11 : Rapport HTML (/IP)"
    echo -e "\e[31mQ) [QUITTER] Sortir définitivement du script\e[0m"
    echo ""
    read -p "Choisissez une option (A, Q ou 1-11) : " choix

    # Convertir en majuscule si l'utilisateur tape une minuscule
    choix=${choix^^}

    # Quitte si l'utilisateur tape Q ou s'il appuie directement sur Entrée
    if [ "$choix" = "Q" ] || [ -z "$choix" ]; then
        echo -e "\n\e[33m[!] Fermeture du script. Au revoir !\e[0m"
        break
    fi

    DateStr=$(date +"%Y%m%d_%H%M%S")
    OutDir="./out"
    mkdir -p "$OutDir"

    # ---------------------------------------------------------------------
    # FONCTIONS DES ÉTAPES
    # ---------------------------------------------------------------------
    run_etape_1() {
        echo -e "\n\e[36m[1/11] Étape 1 : Extraction des .gz...\e[0m"
        find "$ApachePath" -name "*.gz" -exec gzip -d {} + 2>/dev/null
        echo -e "\e[32mTerminé.\e[0m"
    }

    run_etape_2() {
        echo -e "\n\e[36m[2/11] Étape 2 : Extraction des IP uniques...\e[0m"
        
        # AWK filtre les logs d'accès, extrait le premier élément ($1) 
        # et sort -u nettoie les doublons de manière ultra rapide
        awk '$0 ~ / - - \[[0-9]{2}\/[A-Za-z]{3}\/[0-9]{4}/ { print $1 }' "$ApachePath"/* 2>/dev/null | grep -E '^[0-9a-fA-F.:]' | sort -u > "$OutDir/${DateStr}.IpUnique.txt"
        
        echo -e "\e[32mFichier généré : $OutDir/${DateStr}.IpUnique.txt\e[0m"
    }
    
    run_etape_3() {
        echo -e "\n\e[36m[3/11] Étape 3 : Calcul de la volumétrie par IP et des taux de succès...\e[0m"
        
        # En-tête strict identique au script PowerShell
        echo "IP;Volumetrie_IP_Mo;Pourcentage_Vol;Total_Requetes;Requetes_Succes_Qty" > "$OutDir/${DateStr}.Liste_IP_Tri_Volumetrie_reponse.csv"
        
        # 1. Calcul du volume global total (sécurisé contre les dossiers vides ou sans correspondance)
        local total_bytes_overall=0
        total_bytes_overall=$(awk '$0 ~ / - - \[[0-9]{2}\/[A-Za-z]{3}\/[0-9]{4}/ { b=$10; if(b=="-"){b=0}; total+=b } END { print total }' "$ApachePath"/* 2>/dev/null)
        
        if [ -z "$total_bytes_overall" ] || [ "$total_bytes_overall" -eq 0 ]; then
            total_bytes_overall=1
        fi

        # 2. Traitement par IP, calcul et formatage des données
        awk -v total_global="$total_bytes_overall" '
        $0 ~ / - - \[[0-9]{2}\/[A-Za-z]{3}\/[0-9]{4}/ {
            ip = $1
            bytes = $10
            status = $9
            
            if (bytes == "-") { bytes = 0 }
            
            sum[ip] += bytes
            count[ip]++
            
            if (status >= 200 && status < 300) {
                success[ip]++
            }
        } 
        END {
            for (i in sum) {
                pct = (sum[i] / total_global) * 100
                succ_qty = success[i] ? success[i] : 0
                
                # Utilisation de %% pour afficher le signe de pourcentage sans casser le printf
                printf "%s;%.2f;%.2f %%;%d;%d\n", i, sum[i]/1024/1024, pct, count[ip], succ_qty
            }
        }' "$ApachePath"/* 2>/dev/null | sort -t';' -k2 -nr >> "$OutDir/${DateStr}.Liste_IP_Tri_Volumetrie_reponse.csv"
        
        echo -e "\e[32mFichier CSV généré.\e[0m"
    }
    
    run_etape_4() {
        echo -e "\n\e[36m[4/11] Étape 4 : Identification du Top 100 des requêtes les plus lourdes...\e[0m"
        
        echo "IP;Taille;Fichier;Ligne;Requete" > "$OutDir/${DateStr}.Top100_Requetes_gourmandes.csv"
        
        awk '
        # Filtre pour analyser uniquement les logs valides
        $0 ~ / - - \[[0-9]{2}\/[A-Za-z]{3}\/[0-9]{4}/ {
            ip = $1
            size = $10
            if (size == "-") { size = 0 }
            
            # Extraction propre de la requete HTTP
            match($0, /"[^"]+"/); 
            req = substr($0, RSTART+1, RLENGTH-2);
            
            # Extraction du nom du fichier seul
            split(FILENAME, path_parts, "/");
            file_name = path_parts[length(path_parts)];
            
            # Formatage CSV
            printf "%s;%d;%s;%d;%s\n", ip, size, file_name, FNR, req
        }' "$ApachePath"/* 2>/dev/null | sort -t';' -k2 -nr | head -n 100 >> "$OutDir/${DateStr}.Top100_Requetes_gourmandes.csv"
        
        echo -e "\e[32mTop 100 CSV généré.\e[0m"
    }
    
    run_etape_5() {
        echo -e "\n\e[36m[5/11] Étape 5 : Analyse des tentatives de Path Traversal...\e[0m"
        
        awk '
        # 1. Filtre pour n'analyser que les lignes de logs d'accès valides
        $0 ~ / - - \[[0-9]{2}\/[A-Za-z]{3}\/[0-9]{4}/ {
            ip = $1
            path = $7 # Dans un log standard, le chemin de la requête (URL) est la 7e colonne
            
            # 2. Recherche des signatures de Path Traversal (claires ou encodées)
            if (path ~ /\.\.\// || path ~ /%2e%2e%2f/ || path ~ /%2E%2E%2F/) {
                print ip
            }
        }' "$ApachePath"/* 2>/dev/null | sort -u > "$OutDir/${DateStr}.IP_Path_Traversale.txt"
        
        echo -e "\e[32mFichier généré : $OutDir/${DateStr}.IP_Path_Traversale.txt\e[0m"
    }
    
    run_etape_6() {
        echo -e "\n\e[36m[6/11] Étape 6 : Recherche des signatures d'injections (SQL/XSS)...\e[0m"
        
        awk '
        # 1. Filtre pour n'analyser que les lignes de logs d'accès valides
        $0 ~ / - - \[[0-9]{2}\/[A-Za-z]{3}\/[0-9]{4}/ {
            ip = $1
            path = $7
            
            # 2. Conversion en minuscules
            url_lower = tolower(path)
            
            # 3. Utilisation de [(] pour isoler la parenthèse proprement sans anti-slash
            if (url_lower ~ /union.*select/ || url_lower ~ /select.*from/ || url_lower ~ /<script>/ || url_lower ~ /%3cscript%3e/ || url_lower ~ /onerror=/ || url_lower ~ /concat[(]/) {
                print ip
            }
        }' "$ApachePath"/* 2>/dev/null | sort -u > "$OutDir/${DateStr}.Injection.txt"
        
        echo -e "\e[32mFichier généré : $OutDir/${DateStr}.Injection.txt\e[0m"
    }
    
    run_etape_7() {
        echo -e "\n\e[36m[7/11] Étape 7 : Extraction des lignes correspondantes aux mots-clés...\e[0m"
        
        # --- AJOUT : Vérification et création du fichier s'il n'existe pas ---
        if [ ! -f "$KeywordFile" ]; then
            echo -e "\e[33mLe fichier de mots-clés n'existe pas. Création automatique avec les valeurs par défaut...\e[0m"
            # Crée le dossier parent si nécessaire
            mkdir -p "$(dirname "$KeywordFile")"
            # Écrit les mots clés par défaut (un par ligne)
            cat <<EOF > "$KeywordFile"
user
pass
==
EOF
            echo -e "\e[32mFichier créé : $KeywordFile\e[0m"
        fi
        # ---------------------------------------------------------------------
        
        # En-tête strict identique au script PowerShell
        echo "MotCle;Fichier;Ligne;Extract" > "$OutDir/${DateStr}.Keyword_Matches.csv"
        
        # On lit le fichier de mots-clés ligne par ligne
        while IFS= read -r kw || [ -n "$kw" ]; do
            # Nettoyage du retour chariot Windows (\r) éventuel
            kw=$(echo "$kw" | tr -d '\r')
            
            # On ignore les lignes vides du fichier de configuration
            [ -z "$kw" ] && continue
            
            # AWK cherche le mot-clé de façon stricte (littérale) et extrait le contexte
            awk -v kw="$kw" '
            index($0, kw) > 0 {
                # Extraction du nom du fichier seul sans son chemin
                split(FILENAME, path_parts, "/");
                file_name = path_parts[length(path_parts)];
                
                # Nettoyage des espaces/tabulations superflus en début/fin de ligne (Trim)
                gsub(/^[ \t]+|[ \t]+$/, "", $0);
                
                # Écriture dans le format CSV attendu
                printf "%s;%s;%d;%s\n", kw, file_name, FNR, $0
            }' "$ApachePath"/* 2>/dev/null >> "$OutDir/${DateStr}.Keyword_Matches.csv"
            
        done < "$KeywordFile"
        
        echo -e "\e[32mFichier CSV généré.\e[0m"
    }
	
	   run_etape_8() {
        echo -e "\n\e[36m[8/11] Étape 8 : Extraction par mots-clés (.csv) - URL UNIQUEMENT...\e[0m"
        
        # Vérification et création du fichier s'il n'existe pas
        if [ ! -f "$KeywordFile" ]; then
            echo -e "\e[33mLe fichier de mots-clés n'existe pas. Création automatique avec les valeurs par défaut...\e[0m"
            mkdir -p "$(dirname "$KeywordFile")"
            cat <<EOF > "$KeywordFile"
user
pass
==
EOF
            echo -e "\e[32mFichier créé : $KeywordFile\e[0m"
        fi
        
        # En-tête strict du fichier CSV
        echo "MotCle;Fichier;Ligne;Extract" > "$OutDir/${DateStr}.Keyword_Matches_URL_Only.csv"
        
        # Lecture du fichier de mots-clés ligne par ligne
        while IFS= read -r kw || [ -n "$kw" ]; do
            # Nettoyage du retour chariot Windows (\r) éventuel
            kw=$(echo "$kw" | tr -d '\r')
            
            # On ignore les lignes vides du fichier de configuration
            [ -z "$kw" ] && continue
            
            # AWK cherche le mot-clé de façon stricte uniquement dans la colonne $7 (l'URL)
            awk -v kw="$kw" '
            $0 ~ / - - \[[0-9]{2}\/[A-Za-z]{3}\/[0-9]{4}/ && index($7, kw) > 0 {
                # Extraction du nom du fichier seul sans son chemin
                split(FILENAME, path_parts, "/");
                file_name = path_parts[length(path_parts)];
                
                # Nettoyage des espaces/tabulations superflus en début/fin de ligne (Trim)
                gsub(/^[ \t]+|[ \t]+$/, "", $0);
                
                # Écriture dans le format CSV attendu
                printf "%s;%s;%d;%s\n", kw, file_name, FNR, $0
            }' "$ApachePath"/* 2>/dev/null >> "$OutDir/${DateStr}.Keyword_Matches_URL_Only.csv"
            
        done < "$KeywordFile"
        
        echo -e "\e[32mFichier CSV généré : $OutDir/${DateStr}.Keyword_Matches_URL_Only.csv\e[0m"
    }
	
    
    run_etape_9() {
        echo -e "\n\e[36m[9/11] Étape 9 : Classement des User-Agents par IP (Format JSON)...\e[0m"
        
        local JsonFile="$OutDir/${DateStr}.UserAgents_par_IP.json"
        echo "[" > "$JsonFile"
        
        # On passe les guillemets (q) et les retours à la ligne (nl) en variables
        awk -v q='"' -v nl='\n' '
        $0 ~ / - - \[[0-9]{2}\/[A-Za-z]{3}\/[0-9]{4}/ {
            ip = $1
            match($0, /"[^"]*"$/);
            ua = substr($0, RSTART + 1, RLENGTH - 2);
            if (ua == "" || ua == "-") { ua = "Inconnu" }
            
            # Échappement des guillemets internes à l_User-Agent
            gsub(/"/, "\\\"", ua);
            
            ua_count[ip, ua]++
            if (!seen_ip_ua[ip, ua]++) {
                ip_ua_list[ip, ++ua_distinct[ip]] = ua
            }
        } 
        END {
            total_ips = 0
            for (ip in ua_distinct) {
                ip_index[++total_ips] = ip
            }
            
            # Tri des IP (décroissant)
            for (i = 1; i <= total_ips; i++) {
                for (j = i + 1; j <= total_ips; j++) {
                    if (ua_distinct[ip_index[j]] > ua_distinct[ip_index[i]]) {
                        temp = ip_index[i]; ip_index[i] = ip_index[j]; ip_index[j] = temp
                    }
                }
            }
            
            # Génération du JSON
            for (m = 1; m <= total_ips; m++) {
                ip = ip_index[m]
                n = ua_distinct[ip]
                
                # Tri des UA par fréquence
                for (i = 1; i <= n; i++) {
                    for (j = i + 1; j <= n; j++) {
                        if (ua_count[ip, ip_ua_list[ip, j]] > ua_count[ip, ip_ua_list[ip, i]]) {
                            temp = ip_ua_list[ip, i]; ip_ua_list[ip, i] = ip_ua_list[ip, j]; ip_ua_list[ip, j] = temp
                        }
                    }
                }
                
                printf "  {%s", nl
                printf "    %sip%s: %s%s%s,%s", q, q, q, ip, q, nl
                printf "    %snombre_ua_uniques%s: %d,%s", q, q, n, nl
                printf "    %suser_agents%s: [%s", q, q, nl
                
                for (k = 1; k <= n; k++) {
                    current_ua = ip_ua_list[ip, k]
                    qty = ua_count[ip, current_ua]
                    
                    printf "       { %sqty%s: %d, %sua%s: %s%s%s }", q, q, qty, q, q, q, current_ua, q
                    if (k < n) printf ",%s", nl
                    else printf "%s", nl
                }
                
                printf "    ]%s", nl
                if (m < total_ips) printf "  },%s", nl
                else printf "  %s", nl
            }
        }' "$ApachePath"/* 2>/dev/null >> "$JsonFile"
        
        echo "]" >> "$JsonFile"
        echo -e "\e[32mFichier JSON généré sans erreur : $JsonFile\e[0m"
    }
    
    run_etape_10() {
        echo -e "\n\e[36m[10/11] Étape 10 : Génération du rapport HTML interactif...\e[0m"
        
        local HtmlFile="$OutDir/${DateStr}.Rapport_Visuel.html"
        local current_date=$(date +"%d/%m/%Y %H:%M:%S")

        # 1. Calcul de la volumétrie totale globale
        local total_bytes_overall=0
        total_bytes_overall=$(awk '$0 ~ / - - \[[0-9]{2}\/[A-Za-z]{3}\/[0-9]{4}/ { b=$10; if(b=="-"){b=0}; total+=b } END { print total }' "$ApachePath"/* 2>/dev/null)
        
        if [ -z "$total_bytes_overall" ] || [ "$total_bytes_overall" -eq 0 ]; then
            total_bytes_overall=1
        fi
        
        local total_mo_overall=$(awk -v tot="$total_bytes_overall" 'BEGIN { printf "%.2f", tot/1024/1024 }')

        # 2. Génération des lignes du tableau HTML
        local html_rows=""
        html_rows=$(awk -v total_global="$total_bytes_overall" -v q='"' '
        $0 ~ / - - \[[0-9]{2}\/[A-Za-z]{3}\/[0-9]{4}/ {
            ip = $1
            bytes = $10
            if (bytes == "-") { bytes = 0 }
            sum[ip] += bytes
            count[ip]++
        } END {
            for (i in sum) {
                pct = (sum[i] / total_global) * 100
                printf "<tr><td>%s</td><td data-val=%s%d%s>%.2f Mo</td><td data-val=%s%.4f%s>%.2f %%</td><td data-val=%s%d%s>%d</td></tr>\n", i, q, sum[i], q, sum[i]/1024/1024, q, pct, q, pct, q, count[i], q, count[i]
            }
        }' "$ApachePath"/* 2>/dev/null | sort -t'=' -k2 -nr)

        # 3. Écriture du fichier HTML final
        cat <<EOF > "$HtmlFile"
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>Rapport d'Analyse Apache</title>
    <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; margin: 30px; background-color: #f4f6f9; color: #333; }
        .container { max-width: 1200px; margin: auto; background: white; padding: 25px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
        h1, h2 { color: #2c3e50; border-bottom: 2px solid #ecf0f1; padding-bottom: 10px; }
        .info-panel { background-color: #eef2f7; padding: 15px; border-left: 4px solid #3498db; margin-bottom: 20px; border-radius: 0 4px 4px 0; }
        .search-box { margin: 20px 0; padding: 12px; width: 100%; max-width: 400px; border: 1px solid #ccc; border-radius: 4px; font-size: 15px; box-sizing: border-box; }
        table { width: 100%; border-collapse: collapse; margin-top: 10px; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background-color: #34495e; color: white; cursor: pointer; user-select: none; position: relative; }
        th:hover { background-color: #2c3e50; }
        th::after { content: ' ⬘'; font-size: 11px; color: #bbb; position: absolute; right: 10px; }
        tr:hover { background-color: #f5f5f5; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Rapport d'Analyse des Logs Serveur</h1>
        
        <div class="info-panel">
            <p style="margin: 0 0 8px 0;"><strong>Généré le :</strong> $current_date</p>
            <p style="margin: 0;"><strong>Volumétrie Totale du Serveur :</strong> $total_mo_overall Mo</p>
        </div>
        
        <h2>Classement complet des adresses IP par consommation</h2>
        <input type="text" id="search" class="search-box" onkeyup="filterTable()" placeholder="Filtrer par IP, volume, pourcentage...">
        
        <table id="targetTable">
            <thead>
                <tr>
                    <th onclick="sortTable(0, 'str')">Adresse IP</th>
                    <th onclick="sortTable(1, 'num')">Volumétrie</th>
                    <th onclick="sortTable(2, 'num')">% Volumétrie Globale</th>
                    <th onclick="sortTable(3, 'num')">Nombre de Requêtes</th>
                </tr>
            </thead>
            <tbody>
$html_rows
            </tbody>
        </table>
    </div>

    <script>
        function filterTable() {
            const input = document.getElementById("search").value.toLowerCase();
            const rows = document.querySelectorAll("#targetTable tbody tr");
            rows.forEach(row => {
                row.style.display = row.innerText.toLowerCase().includes(input) ? "" : "none";
            });
        }

        function sortTable(colIndex, type) {
            const table = document.getElementById("targetTable");
            const tbody = table.tBodies[0];
            const rows = Array.from(tbody.rows);
            
            this.ascFlags = this.ascFlags || {};
            const desc = this.ascFlags[colIndex] ? false : true;
            this.ascFlags[colIndex] = desc;

            rows.sort((a, b) => {
                const cellA = a.cells[colIndex];
                const cellB = b.cells[colIndex];
                
                let valA = cellA.innerText;
                let valB = cellB.innerText;
                
                if (cellA.hasAttribute('data-val')) {
                    valA = parseFloat(cellA.getAttribute('data-val')) || 0;
                    valB = parseFloat(cellB.getAttribute('data-val')) || 0;
                } else if (type === 'num') {
                    valA = parseFloat(valA.replace(/[^0-9.]/g, '')) || 0;
                    valB = parseFloat(valB.replace(/[^0-9.]/g, '')) || 0;
                }
                
                if (valA === valB) return 0;
                return desc ? (valA > valB ? 1 : -1) : (valA < valB ? 1 : -1);
            });
            
            rows.forEach(row => tbody.appendChild(row));
        }
    </script>
</body>
</html>
EOF

        echo -e "\e[32mRapport HTML généré avec succès : $HtmlFile\e[0m"
    }

    run_etape_11() {
        echo -e "\n\e[36m[11/11] Étape 11 : Analyse ciblée et extraction HTML (Zulu, Checkboxes, Paramètres & IP partielles)...\e[0m"
        
        # 1. Demande interactive avec nettoyage des espaces (Trim)
        local raw_ip=""
        read -p "Entrez l'adresse IP complète ou partielle à analyser (ex: 192.168) : " raw_ip
        
        local target_ip=""
        target_ip=$(echo "$raw_ip" | xargs) # Supprime les espaces au début et à la fin
        
        if [ -z "$target_ip" ]; then
            echo -e "\e[31mErreur : Aucune saisie détectée. Annulation.\e[0m"
            return 1
        fi
        
        # Sécurisation du nom de fichier (retire les caractères spéciaux interdits)
        local safe_ip_name=$(echo "$target_ip" | tr -cd 'A-Za-z0-9._-')
        local HtmlFile="$OutDir/${DateStr}.Analyse_Ciblee_IP_${safe_ip_name}.html"
        local current_date=$(date -u +"%Y-%m-%dT%H:%M:%SZ") # Date de génération au format Zulu
        
        echo -e "\e[33mAnalyse des logs pour les entrées contenant '$target_ip'...\e[0m"

        # 2. Extraction et conversion via AWK (Recherche globale dans la ligne et Regex tolérante)
        local html_rows=""
        html_rows=$(awk -v target="$target_ip" -v q='"' '
        # Cherche le motif dans toute la ligne ($0) et valide la présence d_une structure de date Apache
        index($0, target) > 0 && $0 ~ /\[[0-9]{2}\/[A-Za-z]{3}\/[0-9]{4}/ {
            
            # Extraction dynamique de l_IP (on récupère le tout premier mot de la ligne)
            ip_trouvee = $1
            
            # --- CONVERSION DE LA DATE EN FORMAT ZULU (UTC) ---
            match($0, /\[[^\]]+\]/);
            raw_date = substr($0, RSTART+1, RLENGTH-2);
            split(raw_date, parts, /[\/ :]/);
            
            # Correspondance des mois anglais en chiffres
            m["Jan"]=1; m["Feb"]=2; m["Mar"]=3; m["Apr"]=4; m["May"]=5; m["Jun"]=6;
            m["Jul"]=7; m["Aug"]=8; m["Sep"]=9; m["Oct"]=10; m["Nov"]=11; m["Dec"]=12;
            
            # Génération du timestamp local via mktime (YYYY MM DD HH MM SS)
            mktime_str = sprintf("%04d %02d %02d %02d %02d %02d", parts[3], m[parts[2]], parts[1], parts[4], parts[5], parts[6]);
            local_timestamp = mktime(mktime_str);
            
            # Analyse et application du fuseau horaire (ex: +0200)
            sign = substr(parts[7], 1, 1);
            tz_h = substr(parts[7], 2, 2) + 0;
            tz_m = substr(parts[7], 4, 2) + 0;
            tz_seconds = (tz_h * 3600) + (tz_m * 60);
            
            if (sign == "+")      utc_timestamp = local_timestamp - tz_seconds;
            else if (sign == "-") utc_timestamp = local_timestamp + tz_seconds;
            else                  utc_timestamp = local_timestamp;
            
            # Formatage de la date finale en ISO 8601 Zulu
            zulu_date = strftime("%Y-%m-%dT%H:%M:%SZ", utc_timestamp);
            # --------------------------------------------------

            # Extraction de la Méthode et de l_URL
            match($0, /"[^"]+"/);
            req_full = substr($0, RSTART+1, RLENGTH-2);
            split(req_full, req_parts, " ");
            method = req_parts[1] ? req_parts[1] : "-";
            url = req_parts[2] ? req_parts[2] : "-";
            
            # Recherche robuste du code statut (le premier nombre à 3 chiffres après la requête)
            status = "-"
            for(i=3; i<=NF; i++) {
                if($i ~ /^[1-5][0-9][0-9]$/) {
                    status = $i
                    break
                }
            }
            
            # Nom court du fichier de log
            split(FILENAME, path_parts, "/");
            file_name = path_parts[length(path_parts)];
            
            # Détection de l_extension gérant les fins de chaîne ($) OU les paramètres d_URL (?)
            ext = "autre"
            if (url ~ /\.(png|PNG)(\?|$)/) ext = "png"
            else if (url ~ /\.(css|CSS)(\?|$)/) ext = "css"
            else if (url ~ /\.(ico|ICO)(\?|$)/) ext = "ico"
            else if (url ~ /\.(js|JS)(\?|$)/) ext = "js"
            else if (url ~ /\.(jpg|jpeg|JPG|JPEG|gif|GIF|webp|WEBP)(\?|$)/) ext = "image"
            else if (url ~ /\.(php|PHP)(\?|$)/) ext = "php"
            else if (url ~ /\.(json|JSON)(\?|$)/) ext = "json"
            else if (url ~ /\.(woff2|WOFF2)(\?|$)/) ext = "woff2"
            
            # Génération de la ligne du tableau
            printf "<tr data-method=%s%s%s data-status=%s%s%s data-ext=%s%s%s><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d</td></tr>\n", q, method, q, q, status, q, q, ext, q, zulu_date, ip_trouvee, method, url, status, file_name, FNR
        }' "$ApachePath"/* 2>/dev/null)

        if [ -z "$html_rows" ]; then
            echo -e "\e[31mAucune entrée trouvée pour le motif : $target_ip\e[0m"
            return 1
        fi

        # 3. Écriture de l'interface HTML finale
        cat <<EOF > "$HtmlFile"
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>Analyse ciblée : $target_ip</title>
    <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; margin: 30px; background-color: #f4f6f9; color: #333; }
        .container { max-width: 1500px; margin: auto; background: white; padding: 25px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
        h1, h2 { color: #2c3e50; border-bottom: 2px solid #ecf0f1; padding-bottom: 10px; }
        .info-panel { background-color: #eef2f7; padding: 15px; border-left: 4px solid #e67e22; margin-bottom: 20px; border-radius: 0 4px 4px 0; }
        .filter-section { display: flex; flex-direction: column; gap: 15px; margin: 20px 0; padding: 15px; background: #f9f9f9; border: 1px solid #ddd; border-radius: 6px; }
        .filter-row { display: flex; flex-wrap: wrap; gap: 20px; align-items: center; }
        .filter-group { display: flex; flex-direction: column; gap: 5px; }
        .checkbox-container { display: flex; flex-wrap: wrap; gap: 12px; background: white; padding: 8px 12px; border: 1px solid #ccc; border-radius: 4px; }
        .checkbox-item { display: flex; align-items: center; gap: 5px; font-size: 14px; font-weight: 500; cursor: pointer; }
        .checkbox-item input { min-width: auto; cursor: pointer; }
        .counter-badge { display: inline-block; background-color: #2980b9; color: white; padding: 6px 12px; border-radius: 20px; font-weight: bold; font-size: 14px; margin-bottom: 15px; }
        select, input { padding: 8px; border: 1px solid #ccc; border-radius: 4px; font-size: 14px; min-width: 160px; box-sizing: border-box; }
        table { width: 100%; border-collapse: collapse; margin-top: 5px; }
        th, td { padding: 10px; text-align: left; border-bottom: 1px solid #ddd; font-size: 14px; }
        th { background-color: #34495e; color: white; cursor: pointer; user-select: none; position: relative; }
        th:hover { background-color: #2c3e50; }
        th::after { content: ' ⬘'; font-size: 10px; color: #bbb; position: absolute; right: 8px; }
        tr:hover { background-color: #f5f5f5; }
        .status-2xx { color: green; font-weight: bold; }
        .status-4xx { color: red; font-weight: bold; }
        .status-3xx { color: orange; font-weight: bold; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Rapport d'Investigation de Logs (Recherche Ciblée)</h1>
        
        <div class="info-panel">
            <p style="margin: 0 0 6px 0;"><strong>Recherche effectuée sur le motif :</strong> <span style="font-size: 16px; color: #e67e22;">$target_ip</span></p>
            <p style="margin: 0;"><strong>Généré le (UTC) :</strong> $current_date</p>
        </div>
        
        <h2>Filtres applicables en temps réel</h2>
        <div class="filter-section">
            <div class="filter-row">
                <div class="filter-group">
                    <label style="font-weight: bold;">Recherche globale (IP, URL...) :</label>
                    <input type="text" id="search" onkeyup="applyFilters()" placeholder="Ex: 192.168.1, /admin...">
                </div>
                <div class="filter-group">
                    <label style="font-weight: bold;">Méthode HTTP :</label>
                    <select id="filterMethod" onchange="applyFilters()">
                        <option value="ALL">Toutes</option>
                        <option value="GET">GET</option>
                        <option value="POST">POST</option>
                        <option value="PUT">PUT</option>
                        <option value="DELETE">DELETE</option>
                    </select>
                </div>
                <div class="filter-group">
                    <label style="font-weight: bold;">Code de réponse :</label>
                    <select id="filterStatus" onchange="applyFilters()">
                        <option value="ALL">Tous</option>
                        <option value="2xx">Succès (2xx)</option>
                        <option value="3xx">Redirection (3xx)</option>
                        <option value="404">Introuvable (404)</option>
                        <option value="4xx">Erreurs Client (4xx)</option>
                        <option value="5xx">Erreurs Serveur (5xx)</option>
                    </select>
                </div>
            </div>
            
            <div class="filter-group">
                <label style="font-weight: bold;">Extensions à afficher :</label>
                <div class="checkbox-container">
                    <label class="checkbox-item"><input type="checkbox" class="ext-cb" value="php" checked onchange="applyFilters()"> .php</label>
                    <label class="checkbox-item"><input type="checkbox" class="ext-cb" value="json" checked onchange="applyFilters()"> .json</label>
                    <label class="checkbox-item"><input type="checkbox" class="ext-cb" value="autre" checked onchange="applyFilters()"> Pages/Autres</label>
                    <label class="checkbox-item" style="border-left: 1px solid #ddd; padding-left: 10px; margin-left: 5px; color: #7f8c8d;">
                        <input type="checkbox" class="ext-cb" value="js" checked onchange="applyFilters()"> .js
                    </label>
                    <label class="checkbox-item" style="color: #7f8c8d;"><input type="checkbox" class="ext-cb" value="css" checked onchange="applyFilters()"> .css</label>
                    <label class="checkbox-item" style="color: #7f8c8d;"><input type="checkbox" class="ext-cb" value="png" checked onchange="applyFilters()"> .png</label>
                    <label class="checkbox-item" style="color: #7f8c8d;"><input type="checkbox" class="ext-cb" value="image" checked onchange="applyFilters()"> Images (.jpg,.gif,.webp)</label>
                    <label class="checkbox-item" style="color: #7f8c8d;"><input type="checkbox" class="ext-cb" value="ico" checked onchange="applyFilters()"> .ico</label>
                    <label class="checkbox-item" style="color: #7f8c8d;"><input type="checkbox" class="ext-cb" value="woff2" checked onchange="applyFilters()"> .woff2</label>
                </div>
            </div>
        </div>

        <div class="counter-badge" id="resultCounter">
            Chargement des résultats...
        </div>

        <table id="investigationTable">
            <thead>
                <tr>
                    <th onclick="sortTable(0, 'str')">Date & Heure (UTC/Zulu)</th>
                    <th onclick="sortTable(1, 'str')">Adresse IP</th>
                    <th onclick="sortTable(2, 'str')">Méthode</th>
                    <th onclick="sortTable(3, 'str')">Requête URL</th>
                    <th onclick="sortTable(4, 'num')">Statut</th>
                    <th onclick="sortTable(5, 'str')">Fichier Source</th>
                    <th onclick="sortTable(6, 'num')">Ligne</th>
                </tr>
            </thead>
            <tbody>
$html_rows
            </tbody>
        </table>
    </div>

    <script>
        function applyFilters() {
            const searchInput = document.getElementById("search").value.toLowerCase();
            const methodInput = document.getElementById("filterMethod").value;
            const statusInput = document.getElementById("filterStatus").value;
            
            const checkedExtensions = Array.from(document.querySelectorAll(".ext-cb:checked")).map(cb => cb.value);
            
            const rows = document.querySelectorAll("#investigationTable tbody tr");
            let visibleCount = 0;
            
            rows.forEach(row => {
                const textMatch = row.innerText.toLowerCase().includes(searchInput);
                const methodMatch = (methodInput === "ALL") || (row.getAttribute("data-method") === methodInput);
                
                const currentStatus = row.getAttribute("data-status");
                let statusMatch = false;
                if (statusInput === "ALL") statusMatch = true;
                else if (statusInput === "2xx") statusMatch = currentStatus.startsWith("2");
                else if (statusInput === "3xx") statusMatch = currentStatus.startsWith("3");
                else if (statusInput === "4xx") statusMatch = currentStatus.startsWith("4");
                else if (statusInput === "5xx") statusMatch = currentStatus.startsWith("5");
                else statusMatch = (currentStatus === statusInput);
                
                const currentExt = row.getAttribute("data-ext");
                const extMatch = checkedExtensions.includes(currentExt);
                
                if (textMatch && methodMatch && statusMatch && extMatch) {
                    row.style.display = "";
                    visibleCount++;
                } else {
                    row.style.display = "none";
                }
            });
            
            document.getElementById("resultCounter").innerText = 
                visibleCount + " requête(s) affichée(s) sur un total de " + rows.length;
        }

        function sortTable(colIndex, type) {
            const table = document.getElementById("investigationTable");
            const tbody = table.tBodies[0];
            const rows = Array.from(tbody.rows);
            
            this.ascFlags = this.ascFlags || {};
            const desc = this.ascFlags[colIndex] ? false : true;
            this.ascFlags[colIndex] = desc;

            rows.sort((a, b) => {
                let valA = a.cells[colIndex].innerText;
                let valB = b.cells[colIndex].innerText;
                
                if (type === 'num') {
                    valA = parseInt(valA) || 0;
                    valB = parseInt(valB) || 0;
                }
                
                if (valA === valB) return 0;
                return desc ? (valA > valB ? 1 : -1) : (valA < valB ? 1 : -1);
            });
            
            rows.forEach(row => tbody.appendChild(row));
        }

        document.querySelectorAll("#investigationTable tbody tr").forEach(row => {
            const cell = row.cells[4];
            const status = cell.innerText;
            if (status.startsWith("2")) cell.classList.add("status-2xx");
            else if (status.startsWith("3")) cell.classList.add("status-3xx");
            else if (status.startsWith("4") || status.startsWith("5")) cell.classList.add("status-4xx");
        });
        
        applyFilters();
    </script>
</body>
</html>
EOF

        echo -e "\e[32mRapport d'investigation généré avec succès : $HtmlFile\e[0m"
    }

    # ---------------------------------------------------------------------
    # EXÉCUTION DU CHOIX UTILISATEUR
    # ---------------------------------------------------------------------
    case "$choix" in
        A)
            run_etape_1
            run_etape_2
            run_etape_3
            run_etape_4
            run_etape_5
            run_etape_6
            run_etape_7
            run_etape_8
            run_etape_9
			run_etape_10
			run_etape_11
            ;;
        1)  run_etape_1 ;;
        2)  run_etape_2 ;;
        3)  run_etape_3 ;;
        4)  run_etape_4 ;;
        5)  run_etape_5 ;;
        6)  run_etape_6 ;;
        7)  run_etape_7 ;;
        8)  run_etape_8 ;;
        9)  run_etape_9 ;;
        10) run_etape_10 ;;
		11) run_etape_11 ;;
        *)  echo -e "\n\e[31m[!] Option invalide : '$choix'. Veuillez réessayer.\e[0m"
            sleep 2
            ;;
    esac

    echo -e "\n\e[33mAppuyez sur [Entrée] pour revenir au menu principal...\e[0m"
    read -r
done