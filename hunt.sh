#!/bin/bash

TARGET="$1"
DATE=$(date +%Y-%m-%d)
WORKDIR=~/bugbounty-beginner/"$TARGET"/"$DATE"
EMAIL="startnow199519951@gmail.com"

mkdir -p "$WORKDIR"
cd "$WORKDIR" || exit
echo "[+] Pro Hunt started: $TARGET - $DATE"

# Module 1: Subdomains + Takeovers
axiom-scan subfinder -targets "$TARGET" -o subs_axiom.txt 2>/dev/null; cat subs_axiom.txt >> subs.txt
echo "[+] Module 1: Subdomains + Takeovers"
subfinder -d "$TARGET" -all -silent -o subfinder.txt 2>/dev/null
amass enum -passive -timeout 30 -d "$TARGET" -o amass.txt 2>/dev/null
cat subfinder.txt amass.txt 2>/dev/null | sort -u > subs.txt
subjack -w subs.txt -t 50 -timeout 30 -o takeovers.txt 2>/dev/null || touch takeovers.txt
echo "[+] $(wc -l < subs.txt 2>/dev/null || echo 0) subs → subs.txt"

# Module 2: Live Probing
echo "[+] Module 2: Live Probing"
httpx -l subs.txt -silent -title -tech-detect -status-code -follow-redirects -threads 100 -o alive.txt 2>/dev/null || touch alive.txt
echo "[+] $(wc -l < alive.txt 2>/dev/null || echo 0) live hosts → alive.txt"

# Module 3: Endpoints
echo "[+] Module 3: Endpoints"
katana -list alive.txt -depth 3 -headless -silent -o katana.txt 2>/dev/null
gau --subs "$TARGET" -o gau.txt 2>/dev/null
waybackurls "$TARGET" 2>/dev/null >> gau.txt || true
cat alive.txt katana.txt gau.txt 2>/dev/null | sort -u > all_urls.txt
echo "[+] $(wc -l < all_urls.txt 2>/dev/null || echo 0) endpoints → all_urls.txt"

# Module 4: Fuzzing
echo "[+] Module 4: Fuzzing"
parallel -j 2 ffuf -delay 0.5 -u {}/FUZZ -w ~/bugbounty-beginner/wordlists/SecLists/Discovery/Web-Content/raft-medium-directories.txt -mc 200,301,302,401,403 -t 50 -s -o /dev/null ::: $(cat alive.txt 2>/dev/null | sed 's|https\?://||' | cut -d/ -f1 | sort -u) > fuzz_dirs.txt 2>/dev/null
cat all_urls.txt 2>/dev/null | grep -E "\?|=" | uro 2>/dev/null > param_base.txt || touch param_base.txt
parallel -j 2 ffuf -u {}FUZZ -w ~/bugbounty-beginner/wordlists/SecLists/Discovery/Web-Content/burp-parameter-names.txt -mc 200,301,302 -t 30 -s -o /dev/null :::: param_base.txt > fuzz_params.txt 2>/dev/null
cat fuzz_dirs.txt fuzz_params.txt 2>/dev/null > fuzz_results.txt
echo "[+] Fuzzing done → fuzz_results.txt"

# Module 5: Vuln Scan + AI
echo "[+] Module 5: Vuln Scan + AI"
nuclei -update-templates -silent

split -l $(( ($(wc -l < alive.txt 2>/dev/null || echo 1) + 9) / 10 )) alive.txt chunk_ 2>/dev/null || cp alive.txt chunk_0
parallel -j 2 nuclei -l {} -severity medium,high,critical -c 10 -bulk-size 10 -rl 5 -silent -o {}.nuclei ::: chunk_* 2>/dev/null
cat *.nuclei 2>/dev/null | sort -u > raw_nuclei.txt
if [ -s raw_nuclei.txt ]; then
  ollama run llama3.2 "Filter false positives, suggest impact/CVSS/payout for bounty, list real ones with PoC ideas: $(cat raw_nuclei.txt)" > ai_validation.txt 2>/dev/null
echo "AI prompt: Generate curl PoC + payout estimate" >> ai_validation.txt
nuclei -l suspects.txt -severity medium,high,critical -c 10 -o chained_vulns.txt 2>/dev/null
else
  echo "No Nuclei findings" > ai_validation.txt
fi
echo "[+] AI validation → ai_validation.txt"

# Module 6: gf Patterns
echo "[+] Module 6: gf Patterns"
patterns="redirect idor ssrf lfi ssti xss debug rce potential"
for pattern in $patterns; do
  gf $pattern all_urls.txt fuzz_results.txt 2>/dev/null | sort -u >> suspects.txt
done
echo "[+] gf done → suspects.txt"

# Module 7: Report & Email (FIXED MIME)
echo "[+] Module 7: Report & Email"
TOTAL_VULNS=$(wc -l < raw_nuclei.txt 2>/dev/null || echo 0)
cat > final_report.md << REPORT
# Pro Bounty Report - $TARGET - $DATE
Subdomains: $(wc -l < subs.txt 2>/dev/null || echo 0)
Live hosts: $(wc -l < alive.txt 2>/dev/null || echo 0)
Endpoints: $(wc -l < all_urls.txt 2>/dev/null || echo 0)
Nuclei findings: $TOTAL_VULNS
Takeovers: $(wc -l < takeovers.txt 2>/dev/null || echo 0)

## AI Validation
$(cat ai_validation.txt 2>/dev/null || echo "No AI analysis")

## Raw Findings
$(cat raw_nuclei.txt suspects.txt fuzz_results.txt takeovers.txt 2>/dev/null || echo "No findings")

Manual validation required.
REPORT

BOUNDARY="==$(date +%s)=="
cat > email.msg << EMAIL
From: Pro Hunt Bot <$EMAIL>
To: $EMAIL
Subject: Pro Hunt Complete - $TARGET - $TOTAL_VULNS findings
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="$BOUNDARY"

--$BOUNDARY
Content-Type: text/markdown
Content-Disposition: attachment; filename="final_report.md"

$(cat final_report.md)

EMAIL

for file in raw_nuclei.txt suspects.txt fuzz_results.txt takeovers.txt ai_validation.txt; do
  if [ -s "$file" ]; then
    echo "--$BOUNDARY" >> email.msg
    echo "Content-Type: text/plain" >> email.msg
    echo "Content-Disposition: attachment; filename=\"$file\"" >> email.msg
    echo "" >> email.msg
    cat "$file" >> email.msg
    echo "" >> email.msg
  fi
done

echo "--$BOUNDARY--" >> email.msg

curl -s --url "smtps://smtp.gmail.com:465" --ssl-reqd \
  --mail-from "$EMAIL" --mail-rcpt "$EMAIL" \
  -T email.msg > /dev/null

rm email.msg

echo "[+] Full report + attachments emailed to $EMAIL"
echo "[+] Pro Hunt complete!"


# Module 8: OSINT Credential Leak Check (legal public sources)
echo "[+] Module 8: OSINT Credential Leak Check"
# GitHub API key / token search in public repos
if [ -s github_leaks.json ]; then
  echo "[+] Potential exposed secrets on GitHub → github_leaks.json"
fi

# Pastebin monitoring (public pastes)
curl -s "https://psbdmp.ws/api/search/email/$TARGET" > pastebin_leaks.json || touch pastebin_leaks.json
if grep -q "found" pastebin_leaks.json; then
  echo "[+] Pastes found with $TARGET → pastebin_leaks.json"
fi

# Add to report
cat >> final_report.md << REPORT

## OSINT Credential Leaks
GitHub leaks: $(jq length github_leaks.json 2>/dev/null || echo 0)
Pastebin hits: $(jq '.data | length' pastebin_leaks.json 2>/dev/null || echo 0)

Manual validation required (false positives common).

REPORT

