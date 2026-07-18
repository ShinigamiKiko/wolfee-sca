#!/bin/sh
set -e

DATA=/app/data
mkdir -p $DATA/osv $DATA/poc

echo "=== Fetching CISA KEV ==="
wget -q -O $DATA/kev.json \
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
echo "[OK] KEV: $(cat $DATA/kev.json | grep -o '"cveID"' | wc -l) entries"

echo "=== Fetching EPSS ==="
wget -q -O $DATA/epss.csv.gz \
  "https://epss.cyentia.com/epss_scores-current.csv.gz"
gunzip -f $DATA/epss.csv.gz
echo "[OK] EPSS: $(wc -l < $DATA/epss.csv) rows"

echo "=== Fetching Toxic repos ==="
wget -q -O $DATA/toxic.json \
  "https://raw.githubusercontent.com/toxic-repos/toxic-repos/main/data/json/toxic-repos.json"
echo "[OK] Toxic: $(cat $DATA/toxic.json | grep -o '"name"' | wc -l) entries"

echo "=== Fetching OSV — NPM ==="
wget -q -O $DATA/osv/npm.zip \
  "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip"
unzip -q -o $DATA/osv/npm.zip -d $DATA/osv/npm
rm $DATA/osv/npm.zip
echo "[OK] OSV/npm: $(ls $DATA/osv/npm | wc -l) files"

echo "=== Fetching OSV — PyPI ==="
wget -q -O $DATA/osv/pypi.zip \
  "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
unzip -q -o $DATA/osv/pypi.zip -d $DATA/osv/pypi
rm $DATA/osv/pypi.zip
echo "[OK] OSV/pypi: $(ls $DATA/osv/pypi | wc -l) files"

echo "=== Fetching OSV — Maven ==="
wget -q -O $DATA/osv/maven.zip \
  "https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip"
unzip -q -o $DATA/osv/maven.zip -d $DATA/osv/maven
rm $DATA/osv/maven.zip
echo "[OK] OSV/maven: $(ls $DATA/osv/maven | wc -l) files"

echo "=== Fetching OSV — Go ==="
wget -q -O $DATA/osv/go.zip \
  "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip"
unzip -q -o $DATA/osv/go.zip -d $DATA/osv/go
rm $DATA/osv/go.zip
echo "[OK] OSV/go: $(ls $DATA/osv/go | wc -l) files"

echo "=== Fetching OSV — crates.io ==="
wget -q -O $DATA/osv/cargo.zip \
  "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip"
unzip -q -o $DATA/osv/cargo.zip -d $DATA/osv/cargo
rm $DATA/osv/cargo.zip
echo "[OK] OSV/cargo: $(ls $DATA/osv/cargo | wc -l) files"

echo "=== Fetching OSV — NuGet ==="
wget -q -O $DATA/osv/nuget.zip \
  "https://osv-vulnerabilities.storage.googleapis.com/NuGet/all.zip"
unzip -q -o $DATA/osv/nuget.zip -d $DATA/osv/nuget
rm $DATA/osv/nuget.zip
echo "[OK] OSV/nuget: $(ls $DATA/osv/nuget | wc -l) files"

echo "=== Fetching PoC-in-GitHub index ==="
# Clone only sparse index (list of years/CVEs without full git history)
CURRENT_YEAR=$(date +%Y)
for YEAR in $(seq 2010 $CURRENT_YEAR); do
  wget -q --tries=2 --timeout=30 \
    -O $DATA/poc/${YEAR}.tmp \
    "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/${YEAR}/" 2>/dev/null || true
  # Extract CVE json links
  grep -oE 'CVE-[0-9]+-[0-9]+\.json' $DATA/poc/${YEAR}.tmp 2>/dev/null | sort -u \
    > $DATA/poc/${YEAR}_index.txt || true
  rm -f $DATA/poc/${YEAR}.tmp
  COUNT=$(wc -l < $DATA/poc/${YEAR}_index.txt 2>/dev/null || echo 0)
  [ "$COUNT" -gt "0" ] && echo "[OK] PoC index ${YEAR}: ${COUNT} CVEs"
done

echo "=== Fetching NVD CVSS feeds (fkie-cad reconstruction) ==="
mkdir -p $DATA/nvd
for YEAR in $(seq 2018 $(date +%Y)); do
  wget -q --tries=2 --timeout=60 \
    -O $DATA/nvd/CVE-${YEAR}.json.xz \
    "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-${YEAR}.json.xz" 2>/dev/null && \
  xz -d -f $DATA/nvd/CVE-${YEAR}.json.xz 2>/dev/null && \
  echo "[OK] NVD ${YEAR}: $(wc -c < $DATA/nvd/CVE-${YEAR}.json) bytes" || \
  echo "[SKIP] NVD ${YEAR}: download failed (check network)"
done

echo "=== Fetching PoC-in-GitHub (full clone) ==="
rm -rf /tmp/poc-repo
git clone --depth=1 --single-branch \
  https://github.com/nomi-sec/PoC-in-GitHub.git /tmp/poc-repo 2>/dev/null && {
  for YEAR in $(seq 2015 $(date +%Y)); do
    if [ -d /tmp/poc-repo/${YEAR} ]; then
      rm -rf $DATA/poc/${YEAR}
      cp -r /tmp/poc-repo/${YEAR} $DATA/poc/${YEAR}
      ls $DATA/poc/${YEAR}/*.json 2>/dev/null | xargs -n1 basename 2>/dev/null > $DATA/poc/${YEAR}_index.txt || true
    fi
  done
  rm -rf /tmp/poc-repo
  echo "[OK] PoC: $(find $DATA/poc -name '*.json' 2>/dev/null | wc -l) CVE JSON files"
} || echo "[SKIP] PoC: git clone failed"

echo ""
echo "=== Data fetch complete ==="
du -sh $DATA
